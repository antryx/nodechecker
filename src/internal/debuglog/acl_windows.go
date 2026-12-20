//go:build windows

package debuglog

import (
	"fmt"
	"syscall"
	"unsafe"
)

const (
	sddlRevision1                    = 1
	seFileObject                     = 1
	daclSecurityInformation          = 0x00000004
	protectedDaclSecurityInformation = 0x80000000
)

var (
	advapi32                                           = syscall.NewLazyDLL("advapi32.dll")
	procConvertStringSecurityDescriptorToSecurityDescW = advapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procGetSecurityDescriptorDacl                      = advapi32.NewProc("GetSecurityDescriptorDacl")
	procSetNamedSecurityInfoW                          = advapi32.NewProc("SetNamedSecurityInfoW")
)

// restrictDirACL 在 Windows 上断开目录的父级 DACL 继承，仅授予 SYSTEM、Administrators 与当前用户完全控制。
func restrictDirACL(path string) error {
	proc, err := syscall.GetCurrentProcess()
	if err != nil {
		return fmt.Errorf("获取当前进程句柄失败: %w", err)
	}
	var tok syscall.Token
	if err := syscall.OpenProcessToken(proc, syscall.TOKEN_QUERY, &tok); err != nil {
		return fmt.Errorf("打开进程令牌失败: %w", err)
	}
	defer tok.Close()

	tu, err := tok.GetTokenUser()
	if err != nil {
		return fmt.Errorf("获取当前用户 SID 失败: %w", err)
	}
	sid, err := tu.User.Sid.String()
	if err != nil {
		return fmt.Errorf("格式化当前用户 SID 失败: %w", err)
	}
	sddl, err := restrictedDirSDDL(sid)
	if err != nil {
		return err
	}

	sddlPtr, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return fmt.Errorf("编码 SDDL 失败: %w", err)
	}
	var sd uintptr
	r1, _, callErr := procConvertStringSecurityDescriptorToSecurityDescW.Call(
		uintptr(unsafe.Pointer(sddlPtr)),
		sddlRevision1,
		uintptr(unsafe.Pointer(&sd)),
		0,
	)
	if r1 == 0 {
		// Win32 该 API 失败时 GetLastError 常为 0，直接 %w 会打印「The operation completed
		// successfully」，看起来像成功，反而误导排查。
		if callErr == syscall.Errno(0) {
			return fmt.Errorf("解析安全描述符失败（GetLastError=0，多半是 SDDL 非法）: %s", sddl)
		}
		return fmt.Errorf("解析安全描述符失败: %w", callErr)
	}
	defer syscall.LocalFree(syscall.Handle(sd))

	var daclPresent uint32
	var dacl uintptr
	var daclDefaulted uint32
	r1, _, callErr = procGetSecurityDescriptorDacl.Call(
		sd,
		uintptr(unsafe.Pointer(&daclPresent)),
		uintptr(unsafe.Pointer(&dacl)),
		uintptr(unsafe.Pointer(&daclDefaulted)),
	)
	if r1 == 0 {
		return fmt.Errorf("读取 DACL 失败: %w", callErr)
	}
	if daclPresent == 0 || dacl == 0 {
		return fmt.Errorf("安全描述符不包含 DACL")
	}

	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return fmt.Errorf("编码目录路径失败: %w", err)
	}
	secInfo := uintptr(daclSecurityInformation | protectedDaclSecurityInformation)
	r1, _, _ = procSetNamedSecurityInfoW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		seFileObject,
		secInfo,
		0,
		0,
		dacl,
		0,
	)
	if r1 != 0 {
		return fmt.Errorf("设置目录 ACL 失败: %w", syscall.Errno(r1))
	}
	return nil
}
