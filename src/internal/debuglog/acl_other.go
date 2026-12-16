//go:build !windows

package debuglog

func restrictDirACL(string) error {
	return nil
}
