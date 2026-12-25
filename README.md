# bash-astpack

把 bash 脚本的 AST 加密、分块、烧入 ELF 可加载段，生成独立的 `SCRIPT.ast`
可执行文件。项目完全独立于原始 bash 源码目录，不修改或依赖 `/root/bash-5.3`。

## 目录树

```text
/root/bash-astpack/
├── bin/
│   ├── packer              # x86_64 单文件独立 packer（动态链接 libc/libtinfo）
│   ├── packer-aarch64-musl-static-pie  # aarch64 musl static-pie 单文件 packer
│   └── bash-ast-compile    # 未加密 AST 内联工具（调试/对照用）
├── src/                    # 我们对 bash 的扩展源码（不放进 bash 源码目录）
│   ├── ast_embed.c
│   ├── ast_embed.h
│   ├── ast_pack.c
│   └── BASH_ENV.sh         # 编译期内置的运行时优先执行脚本（加密）
├── patches/
│   └── bash-5.3-ast-embed.patch   # 对 shell.c / eval.c / Makefile.in 的补丁
├── scripts/
│   ├── prepare-source.sh                   # 从 ~/bash-5.3.tar.gz 解压干净源码并打补丁
│   ├── build-standalone-packer.sh          # 构建 x86_64 单文件 bin/packer
│   ├── build-aarch64-musl-static-pie.sh    # 构建 aarch64 musl static-pie 版本
│   ├── gen_bash_env_baked.py               # 把 BASH_ENV.sh 加密生成 C 数据
│   └── packer-project.sh                   # 旧的项目内打包脚本（开发备用）
├── build/                  # 自动生成的隔离源码/构建树和缓存
│   └── bash-5.3/           # 由归档 + 补丁 + src 覆盖层生成
├── tests/                  # 预留测试目录
└── README.md
```

首次打包或 `src/` 改动后，`packer` 会自动调用 `prepare-source.sh`，从
`~/bash-5.3.tar.gz` 解压干净 bash-5.3 到 `build/bash-5.3`，应用补丁、同步
`src/` 文件，再 configure/make 出 host bash。可用：

```bash
BASH_SOURCE_ARCHIVE=/path/to/bash-5.3.tar.gz ./bin/packer test.sh
```

重建干净源码树：

```bash
./scripts/prepare-source.sh --force
```

## aarch64 musl static-pie 版本

已生成：

```text
/root/bash-astpack/bin/packer-aarch64-musl-static-pie
```

特性：

- ELF 64-bit LSB PIE，Machine: AArch64，`static-pie linked`，已 strip
- 无 `PT_INTERP`，无 `NEEDED` 动态库依赖（真正静态 PIE，不依赖 libc/libtinfo）
- 内置 musl libc、bash 解析器、AST 加密器、ELF PT_LOAD 注入器和运行时加载器
- 单独拷这一个文件到任意 aarch64 Linux 用户态即可使用（x86_64 宿主可用
  `qemu-aarch64` 运行）

使用示例：

```bash
# 在 x86_64 上用 qemu 验证
qemu-aarch64 ./bin/packer-aarch64-musl-static-pie test.sh
qemu-aarch64 ./test.sh.ast arg1 arg2
```

在真正的 aarch64 机器上直接执行：

```bash
./packer-aarch64-musl-static-pie test.sh
./test.sh.ast
```

重新构建（自动在 `build/aarch64-musl/bash-5.3` 里从归档建立独立交叉源码树）：

```bash
./scripts/build-aarch64-musl-static-pie.sh
# 强制重新从 ~/bash-5.3.tar.gz 解压构建：
./scripts/build-aarch64-musl-static-pie.sh --force
```

构建依赖（仅构建时）：`/opt/musl-aarch64` 的 aarch64 musl 静态库、
`aarch64-linux-gnu-gcc`（GCC 14 交叉编译器）、`/opt/ollvm-pluto/bin/clang`
（用于交叉编译混淆 `ast_pack.ollvm.o`，缺失时回退普通 `ast_pack.o`）；
生成加密 BASH_ENV 数据需要宿主 `python3`。

已用 `qemu-aarch64` 验证：生成目标 `.ast`、运行参数、字符串/密钥加密、
`BASH_ENV` 屏蔽、strip 后再运行、UPX 压缩后再运行均正常；输出同样保留
PT_LOAD 注入 payload、随机长度密钥、按命令/按字符串延迟解密和反调试逻辑。

## 编译期内置 BASH_ENV.sh（运行时预执行脚本）

`src/BASH_ENV.sh` 用来填写打包脚本运行时**优先执行**的 shell 代码，效果类似
BASH_ENV：在同一个 shell 进程里，先于目标脚本执行，其中设置的变量、函数、
shell 选项、trap 等对后续目标脚本可见。

```bash
# 编辑后重新编译 packer（推荐）
vim src/BASH_ENV.sh
./scripts/build-standalone-packer.sh
./scripts/build-aarch64-musl-static-pie.sh
```

也可以直接编辑 `src/BASH_ENV.sh` 后在项目目录里运行 `bin/packer`：如果
`src/BASH_ENV.sh` 位于 packer 可执行文件的 `../src/`（即项目目录布局），
打包时会优先读取它，无需每次重新编译 packer。把 `bin/packer` 单独拷到
其他目录/机器时，则使用编译期加密烧入 packer 的 BASH_ENV 副本，仍然独立
可用。

打包时会：

1. 解密得到 `src/BASH_ENV.sh` 文本（项目内直接读取源文件，独立 packer 读取
   内置加密副本）；
2. 用 bash 自己的解析器解析成 AST；
3. 将其顶层命令作为前置 chunk，与目标脚本的 AST chunk 一起用该输出文件
   独立的随机密钥/随机长度密钥加密，写入注入的 PT_LOAD 段；
4. 输出 `.ast` 中不会残留 packer 自用的 BASH_ENV 加密数据块（打包时自动
   清零），只保留按每文件随机密钥加密的前置 AST chunk；
5. 运行时 `reader_loop` 先逐块解密执行 BASH_ENV 前置命令，再执行脚本本体。

`src/BASH_ENV.sh` 本身在 packer 二进制里也是加密存储的（`ASTENV01` 格式，
随机长度密钥 + SHA-256 KDF + ChaCha20 + CRC32），在输出 `.ast` 中则和脚本
AST 一样加密保护；语法错误会在打包时报错且不生成输出 `.ast`。

限制：BASH_ENV 中的 alias 无法在编译期影响已解析的目标脚本（与普通内联
打包的 alias 限制相同）；`return` 在顶层前置 AST 中等同于在非函数/非 source
环境执行。常见的变量、函数、选项、trap 用法正常。

## 用法

### TTY 交互模式

在终端（stdin 为 tty）直接运行 `bin/packer` 或
`bin/packer-aarch64-musl-static-pie` 且不带参数时，会先显示 ANSI 真彩色
A S T banner（颜色渐变与光标恢复序列），然后提示：

```text
请输入脚本文件路径: 
```

输入脚本路径后，输出文件按“输入文件路径 + `.ast`”保存：

```text
test.sh          -> test.sh.ast
/tmp/foo/a.sh    -> /tmp/foo/a.sh.ast
```

输入空行会继续提示，输入不存在或非普通文件路径会提示重新输入。带命令行参数
或 stdin 不是 tty 时保持原 CLI 行为，不打印 banner/提示。

### 命令行模式

```bash
cd /root/bash-astpack
./bin/packer /path/to/test.sh
# 生成 /path/to/test.sh.ast

./test.sh.ast arg1 arg2
```

选项（单文件 `bin/packer`）：

```text
-o OUTPUT      指定输出路径
-h, --help     显示用法
```

`bin/packer` 本身已是 stripped 二进制，输出的 `SCRIPT.ast` 是它的副本，因此默认
也是 stripped 状态。

重新构建单文件 packer：

```bash
./scripts/build-standalone-packer.sh
```

旧的项目内脚本 `scripts/packer-project.sh` 保留作开发备用；它会驱动
`build/bash-5.3` 重新链接，需要项目本地文件，不包含新的独立 packer 安全
注入/BASH_ENV 内置流程，正常使用请用 `bin/packer*`。

## 安全机制

1. **每个文件独立随机密钥 + 随机长度 + nonce**
   - 每次打包从 `/dev/urandom` 生成随机密钥材料，长度在 **24–64 字节**之间随机；
   - 再生成 12 字节随机 nonce；
   - 通过 SHA-256 KDF（`material || nonce || "BASHAST4"`）派生固定 32 字节 ChaCha20 主密钥；
   - 头部记录实际密钥长度 `key_len`，不再使用固定全局 key。
2. **变长密钥分组、错序、反转、掩码**
   - 按实际 `key_len` 拆成最多 16 组（每组 4 字节，最后一组可不足 4 字节）；
   - 用 nonce + key_len 派生 Fisher-Yates 排列把组错序；
   - 每组内部字节反转；
   - 每字节 XOR nonce 派生掩码；
   - 头部 64 字节密钥区只保存变换后的 `key_len` 字节，其余补 0。
3. **按顶层命令分块加密 + 延迟解密**
   - 目录（含每块偏移、长度、CRC32）本身加密；
   - 每个顶层命令用独立派生密钥加密；
   - 启动时只解密目录，不构建任何命令 AST；
   - `reader_loop()` 执行到第 N 条命令时，才解密并反序列化第 N 块，执行后
     `dispose_command()` 释放；未执行命令保持密文状态。
4. **按字符串独立加密**
   - 每条命令 chunk 内的每个 AST 字符串（word、heredoc 结束符、coproc 名
     等）再用独立派生子密钥单独加密；
   - 反序列化该命令时才逐字符串解密成 `WORD_DESC->word`，解密后的临时
     chunk 缓冲立即清零释放。
5. **OLLVM-Pluto 代码混淆**
   - 默认用 `/opt/ollvm-pluto/bin/clang` 编译 `ast_pack.c` 生成
     `ast_pack.ollvm.o` 替换普通 `ast_pack.o` 链接进最终二进制；
   - 默认 passes：`sub,mba,bcf,idc,gle`
     （指令替换、MBA、虚假控制流、间接调用、全局加密）；
   - 编译加 `-fvisibility=hidden`，内部符号不导出；
   - 可通过 `OLLVM_CC`、`OLLVM_PASSES` 覆盖。
   - 注：Pluto 的 `fla` 在含 switch 的函数上存在控制流错误，默认未启用。
6. **烧入 ELF 可加载段 + 符号隐藏**
   - 单文件 `bin/packer` 把 payload 注入为一个新的只读 `PT_LOAD` 段，并同步
     改写对应 section header（`SHT_PROGBITS/SHF_ALLOC`），不依赖文件尾；
   - 运行时 `dl_iterate_phdr` 扫描主程序 `PT_LOAD` 段的 `ASTBURN` 魔数直接
     取得内存地址，不需要链接符号、不读取自身文件；
   - 内部符号编译时 `-fvisibility=hidden`，单文件 packer 和输出 `.ast` 都是
     stripped，动态符号表没有自定义名称；
   - 已测试 `strip -s`、`upx --best`（含先 strip 再 UPX）后仍可运行。
7. **完整性校验**
   - 目录、每个 chunk 都有 CRC32 校验；篡改密文会输出：
     `bash: embedded AST verification failed` 并退出失败。
8. **反 ptrace / 反调试**
   - 检测 `/proc/self/status` 的 `TracerPid`（加载时和每条命令执行前各查一次）；
   - Linux 下 `prctl(PR_SET_DUMPABLE, 0)` 禁止 core dump / 常规 ptrace；
   - 检测到调试器会输出 `bash: execution blocked` 并退出。
9. **环境变量侧信道屏蔽**
   - 嵌入式/打包二进制忽略 `BASH_ENV` / `ENV` 启动文件；
   - 不从环境导入 `SHELLOPTS` / `BASHOPTS`；
   - 不导入环境导出的 shell 函数。

## 行为说明与限制

- 打包二进制仍是完整 bash，只是入口执行内置 AST；位置参数、stdin/stdout/
  stderr、重定向、管道、heredoc、函数、数组、算术、trap、`set -e`、`set -n` 等
  行为与原脚本一致。
- `$0`、`${BASH_SOURCE[0]}`、`$BASH` 指向 `.ast` 二进制路径；报错来源文件
  名也显示二进制路径。
- 因为嵌入模式屏蔽了 `BASH_ENV`/`SHELLOPTS`/导出函数，依赖这些环境注入的
  脚本行为会与普通 bash 不同（这是安全加固的一部分）。
- 脚本自身的 `alias`/`expand_aliases`、`extglob` 等运行时才生效的解析期
  设置不会被编译期解析器看到；这类脚本可能打包失败或语义不同。
- 语法错误在打包期一次性报错（不生成 `.ast`），不会先执行前面的命令。
- 本地执行的代码不可能绝对保密：当前命令执行时其 AST 字符串会进入内存，
  拥有 root/内核权限或能改写二进制的人仍可绕过。加密 + 分块延迟解密 +
  OLLVM + 反调试只是显著提高逆向和内存提取门槛，不是硬件绑定/服务端解密
  级别的绝对保护。
