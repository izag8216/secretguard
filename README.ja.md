# SecretGuard

<p align="center">
  <a href="https://github.com/izag8216/secretguard">
    <img src="header.svg" alt="SecretGuard" width="600" style="border-radius:12px;border:2px solid #00ff88;">
  </a>
</p>

<p align="center">
  <strong>APIキー・トークン・パスワード向けプリコミットシークレットスキャナー</strong><br>
  <sub>シークレットがgit historyに到達する前に検出</sub>
</p>

<p align="center">
  <a href="https://img.shields.io/badge/Python-3.8%2B-3776AB?style=for-the-badge&logo=python&logoColor=white">
    <img src="https://img.shields.io/badge/Python-3.8%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python">
  </a>
  <a href="https://img.shields.io/badge/License-MIT-00ff88?style=for-the-badge">
    <img src="https://img.shields.io/badge/License-MIT-00ff88?style=for-the-badge" alt="License">
  </a>
  <a href="https://img.shields.io/badge/version-0.1.0-00ff88?style=for-the-badge">
    <img src="https://img.shields.io/badge/version-0.1.0-00ff88?style=for-the-badge" alt="Version">
  </a>
</p>

---

## 機能

- **マルチ сигнал検出**: 正規表現パターン（50+シークレット形式）+ シャノンエントロピー分析 + 構造検出
- **Pre-commit Hook**: シークレットがgit historyに到達する前にブロック
- **Allowlist対応**: 既知のセーフパターンをマークして誤検出を削減
- **明確な修復ガイド**: ファイル、行、修復ガイダンスを含む人間可読な出力
- **Pythonネイティブ**: 外部バイナリ不要、純Python実装

## 対応シークレットタイプ

AWSキー、GitHubトークン、Stripeキー、JWTトークン、OpenAI/Anthropic APIキー、Slack/Discordトークン、SMTP認証情報、的秘密鍵（RSA/EC/SSH）、データベース接続文字列など40種以上。

## インストール

### pipの場合

```bash
pip install secretguard
```

### Homebrewの場合

```bash
brew tap izag8216/tap
brew install secretguard
```

## クイックスタート

### ステージされたファイルをスキャン

```bash
secretguard scan --staged --strict
```

### pre-commitフックを設定

```bash
secretguard pre-commit --allowlist .secretguard.yml
```

## 設定

`.secretguard.yml`を作成:

```yaml
version: 1
rules:
  - pattern: "AWS Access Key"
    enabled: true
    comment: "Development environment"
  - pattern: "GitHub Token"
    enabled: true
```

## ライセンス

MIT License - [LICENSE](LICENSE)参照
