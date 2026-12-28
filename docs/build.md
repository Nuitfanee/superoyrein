# PONG ZERO 离线构建

构建目标为破荒·零 DM196 鼠标 APP 与配套 8K 接收器 CPURAD APP。接收器继续使用原厂 CPUAPP。

## 原厂输入

从有权使用的 `00.00.04.11` 原厂固件包取得下列两个 Intel HEX 文件，保持文件名与字节原样，放入本地 `firmware/FACTORY/PONG_ZERO/00.00.04.11/`。构建器会在打补丁前核对 SHA-256 和 APP 入口。

| 角色 | 文件名 | SHA-256 |
| --- | --- | --- |
| 鼠标 APP | `PONG_ZERO_DM196_Mouse_54H_APP_v00.00.04.11_20261216.hex` | `6d0b30a3ba990091c71e4aea1815348dc2cc83123362f50a96e23518c29df3e7` |
| 接收器 CPURAD APP | `PONG_ZERO_DM196_Dongle_54H_v00.00.04.11_20261216_1.hex` | `e9bea000db908d16f85306ad04f866a2c7b1f026d91d1a0895c839a805ff34ea` |

## 构建与复核

使用 Python 3.10 或更新版本。在项目根目录执行：

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m superlamzu build --model PONG_ZERO
.\.venv\Scripts\python.exe -m superlamzu build --model PONG_ZERO --verify
.\.venv\Scripts\python.exe -m unittest discover -s tests
```

构建后的 `firmware/SUPER/PONG_ZERO/NATIVE/latest/` 包含两份同批 APP HEX、各自的验证 JSON，以及记录角色和 SHA-256 的 `release.json` 与 `SUPER_pair.json`。复核会独立重建，比较稀疏地址、入口和字节，并在 Unicorn 中重放鼠标配置、接收器设置转发及快传的实际 Thumb 代码。

快传回放覆盖完整性拒绝、双端传输、提交状态和新版 APP 的 CRC 读回。`boot_copy: offline-model` 表示使用双槽模型检查中断和恢复复制。射频、断电和实机引导行为需要在硬件上单独验收。构建、复核和测试均为离线操作。

检查已构建的鼠标快传镜像：

```powershell
.\.venv\Scripts\python.exe -m superlamzu ota plan --model PONG_ZERO
```

## 安装准备

有线安装使用同一批 `release.json` 中的接收器 CPURAD APP 和鼠标 APP。刷写前分别保存同机恢复材料。恢复时使用对应角色的原厂 APP，保留接收器 CPUAPP、配对、档案与校准数据。网页驱动入口和配置示例见[项目说明](../README.md)。
