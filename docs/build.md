# PONG ZERO 离线构建

从源码可离线构建破荒·零 DM196 的 SUPER `v0.4.1` 配套，包含鼠标 APP 与 8K 接收器 CPURAD APP。接收器继续使用原厂 CPUAPP。仓库提供固件补丁、构建器和命令行工具；原厂固件及 Windows 烧录器源码未包含在仓库中。

## 原厂输入

从有权使用的原厂固件包取得所选版本的两份 Intel HEX。保持文件名和内容原样，按表中的相对路径放入本地仓库。复现两套配套需要下列四个文件。构建器会在打补丁前核对 SHA-256 和 APP 入口。

| 原厂基底 | 角色 | 路径 | SHA-256 |
| --- | --- | --- | --- |
| `00.00.04.11` | 鼠标 APP | `firmware/FACTORY/PONG_ZERO/00.00.04.11/PONG_ZERO_DM196_Mouse_54H_APP_v00.00.04.11_20261216.hex` | `6d0b30a3ba990091c71e4aea1815348dc2cc83123362f50a96e23518c29df3e7` |
| `00.00.04.11` | 接收器 CPURAD APP | `firmware/FACTORY/PONG_ZERO/00.00.04.11/PONG_ZERO_DM196_Dongle_54H_v00.00.04.11_20261216_1.hex` | `e9bea000db908d16f85306ad04f866a2c7b1f026d91d1a0895c839a805ff34ea` |
| `00.00.04.00` | 鼠标 APP | `firmware/FACTORY/PONG_ZERO/PONG_ZERO_DM196_Mouse_54H_APP_v00.00.04.00_20261031.hex` | `9300eab49608422c14ac4fe9870b8a8e759dacb33135aeab4b37cdec3d997f26` |
| `00.00.04.00` | 接收器 CPURAD APP | `firmware/FACTORY/PONG_ZERO/PONG_ZERO_DM196_Dongle_54H_cpurad_App_v00.00.04.00_20261031.hex` | `05d4f13ff11d4b731c9c8ab6378524afc4ddddf546a194ff68c62961abe6ea8c` |

## 构建与复核

使用 Python 3.11 或更新版本。在项目根目录执行：

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

使用默认原厂基底 `00.00.04.11` 构建并复核：

```powershell
.\.venv\Scripts\python.exe -m superlamzu build --model PONG_ZERO
.\.venv\Scripts\python.exe -m superlamzu build --model PONG_ZERO --verify
```

使用原厂基底 `00.00.04.00` 构建并复核：

```powershell
.\.venv\Scripts\python.exe -m superlamzu build --model PONG_ZERO --factory-version 00.00.04.00
.\.venv\Scripts\python.exe -m superlamzu build --model PONG_ZERO --factory-version 00.00.04.00 --verify
```

两套输出各自包含两份同批 APP HEX、角色验证 JSON 和配套清单：

| 原厂基底 | 输出目录 | 配套清单 |
| --- | --- | --- |
| `00.00.04.11` | `firmware/SUPER/PONG_ZERO/NATIVE/latest/` | `release.json`、`SUPER_pair.json` |
| `00.00.04.00` | `build/variants/PONG_ZERO/00.00.04.00/` | `pair.json` |

`--verify` 独立重建并比较输出的地址集合、入口和字节。离线回放在 Unicorn 中执行 PONG ZERO 鼠标和接收器 APP 的真实 Thumb 代码，覆盖配置转发、快传传输、完整性校验、提交和运行 APP 的 CRC32 回读。引导阶段的镜像复制与续拷使用双槽模型验证（`boot_copy: offline-model`）；射频、断电和完整引导链仍需在实机上核验。

检查已构建的鼠标快传镜像和运行离线测试：

```powershell
.\.venv\Scripts\python.exe -m superlamzu ota plan --model PONG_ZERO
.\.venv\Scripts\python.exe -m superlamzu ota plan --model PONG_ZERO --factory-version 00.00.04.00
.\.venv\Scripts\python.exe -m unittest discover -s tests
```

## 安装准备

有线安装应使用同一份配套清单中的接收器 CPURAD APP 和鼠标 APP。刷写前分别保存两端的同机恢复材料，包括配对、档案与校准数据。恢复时使用对应基底、对应角色的原厂 APP，保留接收器 CPUAPP。烧录器下载、网页驱动入口和配置示例见[项目说明](../README.md)。
