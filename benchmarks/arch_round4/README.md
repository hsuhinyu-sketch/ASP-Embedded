# ARCH-4.1 复现

从仓库根目录执行。依赖 Bash、GNU coreutils、Git、Python 3、Rust 和已有 ARCH-3 工作区（含 target 下三个本机产物）。无需启动网关。原始归档只读。每次检查创建新目录，遇到失败保留日志且返回非零。

```bash
sha256sum --quiet -c benchmarks/arch_round4/SHA256SUMS
./benchmarks/arch_round4/run_all.sh
```

没有本机二进制时，可单独执行 `cargo test --locked -p security-audit --test execution_contract` 验证状态模型。不能据此宣称已核验历史产物。复核旧日志结构和样例摘要可单独运行 `python3 -B benchmarks/arch_round4/check.py`。

reference 为开工时的 HEAD、源码范围状态和已存在文件摘要，删除项见 worktree.txt。首次列举时发现两个已删除的旧识别器，清单按实际存在文件生成。摘要不包含源码内容，无法单独还原未提交工作区。diagnostics 按运行记录工具链、HEAD 和测试输入摘要。results 中 status.tsv 每行记录检查名和退出码，静默成功可产生空日志。SHA256SUMS 仅覆盖归档时文件，复跑不得覆盖旧清单。
