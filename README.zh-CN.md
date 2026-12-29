[English](README.md) | [简体中文](README.zh-CN.md)

# F5 BIG-IP BYOL（自带许可证）

一个用于自动配置 F5 许可证的 Python 自动化脚本（BYOL，Bring Your Own License，自带许可证模式）。

## 测试环境

已在以下 F5 BIG-IP 版本上完成测试：

- BIG-IP `21.1.0.4-0.19.3`


## 前置要求

- Python 3.8 或更高版本
- [uv](<https://astral.sh>)（推荐）或 `pip`
- 安装并初始化 F5 BIG-IP 虚拟机（VM）：修改 `root` 用户密码，并获取管理 IP 地址。

## 安装与使用

你可以使用 `uv`（推荐，可自动管理依赖）运行此脚本，也可以手动在 Python 虚拟环境中安装所需依赖。

### 方案一：使用 `uv`（推荐）

`uv` 会自动解析并在隔离环境中安装 `paramiko` 和 `cryptography`，无需手动配置依赖。

1. **直接运行脚本：**bash
   ```bash
   git clone https://github.com/kakashiops/f5-byol-automation
   cd f5-byol-automation
   uv run python f5_byol_automation.py <server_ip> <root_password>
   ```

---

### 方案二：手动安装（`pip`）

1. **克隆代码仓库：**bash
   ```bash
   git clone https://github.com/kakashiops/f5-byol-automation
   cd f5-byol-automation
   ```
2. **创建并激活 Python 虚拟环境：**bash
   ```bash
   python -m venv .venv
   
   # Linux/macOS：
   source .venv/bin/activate
   
   # Windows：
   .venv\Scripts\activate
   ```
3. **安装所需依赖包：**bash
   ```bash
   pip install paramiko cryptography
   ```
   _（或者直接运行__`pip install -r requirements.txt`__）_
4. **运行脚本：**bash
   ```bash
   python f5_byol_automation.py
   ```

## 启用或禁用所需功能

`example-lic.txt` 文件中包含一份经过测试、可正常使用的 BIG-IP F5 LTM 许可证（未测试 GTM，但理论上也应适用）。
此前使用的那些“功能全开”型 BYOL 许可证（现已移至 `all-example-lic-broken.txt`）似乎存在冲突，导致 TMM 进程拦截了 VIP，并抛出 `RST` 错误："VIP disabled (administrative)"（VIP 已被禁用（管理操作））。
期待你提交一份“终极”Pull Request，构建出一份既功能全面又不会引发任何问题的 BYOL 许可证。

## 配置

bash

```bash
python3 f5_byol_automation.py <server_ip> <root_password>
```
