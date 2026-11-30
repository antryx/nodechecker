# ZIP 上传和自动展开

在 GitHub 上上传 ZIP 并提交后，`Extract uploaded ZIP files` workflow 会把新上传的压缩包展开到仓库根目录，并自动提交展开后的文件。若 ZIP 内所有文件都放在同一个顶层文件夹中，会自动去掉这一层包装目录；例如 `node-checker/src/main.go` 会展开为 `src/main.go`。

原始 ZIP 会保留。根目录的 `node-checker-windows.zip` 是发布包，不会自动展开，以免重新生成已清理的文件。脚本拒绝路径穿越和符号链接；如果自动提交失败，请检查仓库的 **Settings → Actions → General → Workflow permissions** 是否允许 **Read and write permissions**。
