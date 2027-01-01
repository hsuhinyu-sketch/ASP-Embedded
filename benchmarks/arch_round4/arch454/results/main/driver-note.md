# 操作记录

主测 steady.sh 正常退出。compare.sh 的各子步骤均已结束并记录为 0。运行 index 时我编辑了该脚本以增加磁盘分支，随后 Bash 在末尾报错退出 127。终端末行人工转录如下，未保存完整外层终端日志。

    benchmarks/arch_round4/arch454/compare.sh: line 42: se: command not found

补充磁盘分支在前版重启断言处退出 1，见 disk/prior.log，未覆盖或补造 prior/results.json。随后按相同 preflight、工作区 TMPDIR 和 group.py 命令独立运行 disk/group，退出 0，温控另见 disk/thermal-group.jsonl。两次执行的子步骤时间线分别见 status.tsv、disk/status.tsv。run.sh 是整理后的复现入口，本次只执行了它的 --review 模式，退出 2。未取得单次全流程成功证据。
