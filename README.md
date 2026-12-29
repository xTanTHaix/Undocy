<div align="center">

<img src="assets/readme/hero-dog-courier.png" alt="Undocy Flying Hero Mascot" width="300" />

# Undocy

**[🇹🇭 ภาษาไทย](README.md)** &nbsp;|&nbsp; **[🇬🇧 English](README-EN.md)**

**แพลตฟอร์มวิเคราะห์โครงสร้างโค้ด, รีวิวโค้ดเชิงลึกแบบ Zero-Dependency, และ Local Git Studio ในหนึ่งเดียวสำหรับ AI Agent & นักพัฒนา**

### For Python • Rust • PyO3 Projects

*Pure MCP-Only • 23 Model-Visible / 62 Total Tools • Embedded Offline Hub UI • ไม่ทิ้งไฟล์ขยะในโปรเจกต์เป้าหมาย*

*Windows 11 x64 & Linux x86_64 • JS/TS/TSX: Static AST Best-Effort*

![Version](https://img.shields.io/badge/version-0.1.1-f59e0b?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-22c55e?style=flat-square)
![Rust](https://img.shields.io/badge/Rust-1.88%2B%20(Edition%202024)-ea580c?style=flat-square)
![Zero-Dep Review](https://img.shields.io/badge/undocy--review-23%20crates%20%7C%200%20external%20deps-0ea5e9?style=flat-square)
![MCP Tools](https://img.shields.io/badge/MCP%20Tools-23%20model%20%2F%2062%20total-8b5cf6?style=flat-square)
![i18n](https://img.shields.io/badge/i18n-TH%20%7C%20EN%20(580%2F580)-14b8a6?style=flat-square)
![Platform](https://img.shields.io/badge/platform-Windows%2011%20x64%20%7C%20Linux%20x86__64-0284c7?style=flat-square)
![Python](https://img.shields.io/badge/Python-3.12%2B%20(Core%3A%200%20pip%20deps)-3776ab?style=flat-square)

[![Rust CI](https://github.com/xTanTHaix/Undocy/actions/workflows/rust.yml/badge.svg)](https://github.com/xTanTHaix/Undocy/actions/workflows/rust.yml)
[![Clippy](https://github.com/xTanTHaix/Undocy/actions/workflows/rust-clippy.yml/badge.svg)](https://github.com/xTanTHaix/Undocy/actions/workflows/rust-clippy.yml)
[![CodeQL](https://github.com/xTanTHaix/Undocy/actions/workflows/codeql.yml/badge.svg)](https://github.com/xTanTHaix/Undocy/actions/workflows/codeql.yml)
[![OSV-Scanner](https://github.com/xTanTHaix/Undocy/actions/workflows/osv-scanner.yml/badge.svg)](https://github.com/xTanTHaix/Undocy/actions/workflows/osv-scanner.yml)

<br />

**[🤖 ติดตั้งด้วย AI Agent (ก๊อปข้อความวาง)](#ติดตั้งด้วย-ai-agent-one-shot-prompt)** &nbsp;•&nbsp;
**[🛠️ ติดตั้งแบบ Manual & Build](#-ติดตั้งแบบ-manual-companion-skill--build-จากซอร์ส)** &nbsp;•&nbsp;
**[📦 62 MCP Tools](#-รายการเครื่องมือ-mcp--resources)** &nbsp;•&nbsp;
**[INSTALL-ANTIGRAVITY.md](INSTALL-ANTIGRAVITY.md)** &nbsp;•&nbsp;
**[INSTALL-MCP.md](INSTALL-MCP.md)**

<br />

<img src="assets/readme/home-dark.png" alt="Undocy Hub Home (Dark)" width="49%" />
<img src="assets/readme/home-light.png" alt="Undocy Hub Home (Light)" width="49%" />

</div>

---

> **หมายเหตุ:** เอกสารนี้เป็นคู่มือหลักของโปรเจกต์ **Undocy `0.1.1`** (schema `0.1.0b`) สำหรับคู่มือติดตั้งแบบละเอียดดูได้ที่ [`INSTALL-ANTIGRAVITY.md`](INSTALL-ANTIGRAVITY.md) และ [`INSTALL-MCP.md`](INSTALL-MCP.md)

## <img src="assets/readme/toc-dog-magnifier-shield.png" alt="" width="56" align="absmiddle" /> สารบัญ

- [ทำไมต้อง Undocy?](#ทำไมต้อง-undocy)
- [ไฮไลต์เด่นที่ครบจบในแอปเดียว](#-ไฮไลต์เด่นที่ครบจบในแอปเดียว)
- [ทัวร์หน้าจอจริง (Dark / Light & Animated GIF)](#ทัวร์หน้าจอจริง-dark--light--animated-gif)
  - [1. หน้าแรก (Home Hub) & ระบบ Static Save](#1-หน้าแรก-home-hub--ระบบ-static-save)
  - [2. แถบนำทาง, ธีม Dot-Matrix, เครื่องเล่นเพลง & DOCy Code Radar](#2-แถบนำทาง-ธีม-dot-matrix-เครื่องเล่นเพลง--docy-code-radar)
  - [3. ภาพรวมสุขภาพโค้ด (Overview Option A3 & Polar Rose)](#-3-ภาพรวมสุขภาพโค้ด-overview-option-a3--polar-rose)
  - [4. ผังวงจรเชื่อมโยง (Trunk-Bus Circuit & Conduit Module Map)](#4-ผังวงจรเชื่อมโยง-trunk-bus-circuit--conduit-module-map)
  - [5. ตรวจสอบคุณภาพ (Audit 10 มิติ) & โครงสร้างข้อมูล (Contracts)](#-5-ตรวจสอบคุณภาพ-audit-10-มิติ--โครงสร้างข้อมูล-contracts)
  - [6. รายงาน, Analysis Logs & รีวิวเชิงลึก (Deep Code Review)](#6-รายงาน-analysis-logs--รีวิวเชิงลึก-deep-code-review)
  - [7. Local Git Studio (Activity, Commits, Diff, Local PRs & Runner)](#-7-local-git-studio-activity-commits-diff-local-prs--runner)
  - [8. บันทึกงาน (GFM Journal) & File Explorer (Edit / Gutter / Undo / Image Preview)](#8-บันทึกงาน-gfm-journal--file-explorer-edit--gutter--undo--image-preview)
- [สถาปัตยกรรมระบบ & เอนจิน Zero-Dependency](#-สถาปัตยกรรมระบบ--เอนจิน-zero-dependency)
- [รายการเครื่องมือ MCP & Resources](#-รายการเครื่องมือ-mcp--resources)
- [ติดตั้งด้วย AI Agent (One-Shot Prompt)](#ติดตั้งด้วย-ai-agent-one-shot-prompt)
- [ติดตั้งแบบ Manual, Companion Skill & Build จากซอร์ส](#-ติดตั้งแบบ-manual-companion-skill--build-จากซอร์ส)
- [ตัวอย่างคำสั่งใช้งานจริง (Suggested Prompts)](#ตัวอย่างคำสั่งใช้งานจริง-suggested-prompts)
- [ผลทดสอบที่ยืนยันแล้ว (v0.1.1)](#-ผลทดสอบที่ยืนยันแล้ว-v011)
- [ขนาดโค้ดเบส (Codebase Breakdown · v0.1.1)](#ขนาดโค้ดเบส-codebase-breakdown--v011)
- [ข้อจำกัดที่ทราบ (Known Limitations)](#-ข้อจำกัดที่ทราบ-known-limitations)
- [Changelog](#changelog)
- [การมีส่วนร่วม, สนับสนุน & ใบอนุญาต](#-การมีส่วนร่วม-สนับสนุน--ใบอนุญาต)

---

<div align="left">
  <img src="assets/logo-256.png" alt="Undocy Dog Opening Book" width="128" />
</div>

## ทำไมต้อง Undocy?

เวลาต้องเข้าไปดูแลรีโพใหญ่ ๆ หรือรีโพที่ไม่คุ้นเคย ปัญหาเดิม ๆ ที่นักพัฒนาและ AI Agent เจอพร้อมกันคือ:
- **อ่านกราฟไม่รู้เรื่อง:** ไฟล์ไหนเรียกไฟล์ไหน วงจรวนซ้ำ (`cycle`) ซ่อนอยู่ตรงไหน แก้จุดเดียวจะพังลามกี่ไฟล์?
- **เครื่องมือรีวิวโค้ด noise เยอะ:** แจ้งเตือนมั่วในไฟล์เทส พลาดช่องโหว่จริงอย่าง SQL f-string หรือเผลอทำค่า secret หลุดลงรายงาน
- **ไม่อยากให้เครื่องมือวิเคราะห์ทิ้งไฟล์ขยะในโปรเจกต์:** Undocy แยกแคช รายงาน ประวัติการแก้ไข (`edit_history`), บันทึกงาน, Local PR และ `.venv` ไว้ใต้ **Workspace Hub** ส่วนกลางทั้งหมด **โปรเจกต์เป้าหมายสะอาด 100%**
- **อยากได้ UI สวย ลื่น ใช้งานได้จริงแบบออฟไลน์:** Hub ทั้งหน้า (`hub.html`, ฟอนต์ Mitr, ไอคอนทั้งหมด, และ DOCy Code Radar) ถูกฝังไว้ในไบนารี Rust `undocy-mcp` เปิดปุ๊บใช้ได้ปั๊บ ไม่ต้อง `pip install` สักตัว

---

## <img src="assets/icons/dog-running-stopwatch.png" alt="" width="40" align="absmiddle" /> ไฮไลต์เด่นที่ครบจบในแอปเดียว

| ความสามารถ | รายละเอียดที่ใช้งานได้จริง |
| :--- | :--- |
| **Pure MCP-Only (Unified Server)** | รวม `undocy` + `undocy-review` ไว้ใต้เซิร์ฟเวอร์ MCP ตัวเดียว — **`23` model-visible tools** + **`39` app-only UI tools** = **`62` รายการ** |
| **Zero-Dep Code Review Engine** | `undocy-review/` **`23` Rust crates** ใช้ **`0` external crates** (`Cargo.lock` มี `0` `source =`), บังคับ `unsafe_code = "forbid"` และ `clippy::unwrap_used = "deny"` |
| **Default Dark + Static Save** | เปิดครั้งแรกเป็นธีมมืด (`dark` / `onyx`) เสมอไม่ถูก host เขียนทับ พร้อมบันทึกจุดล่าสุด (`last_state`) ลง `<hub>/ui_prefs.json` แบบ atomic — ปิดแล้วเปิดใหม่กลับมาอยู่ที่เดิมเป๊ะ |
| **Secret Redaction First** | ปิดบังค่าความลับเป็น `[REDACTED]` พร้อมตรวจ path/filename แบบเป็นหนึ่งเดียวข้าม `review_manifest.json` และ `review_threads.jsonl` |
| **Cross-Language Wiring & Automata** | วิเคราะห์ Python, Rust, PyO3 bridges (JS/TS/TSX แบบ best-effort), ตรวจ Tarjan SCC cycles รวมถึง `EdgeKind::Call`, และเรียนรู้พฤติกรรมจริงด้วย Active Automaton Learning |
| **Local Git Studio ในตัว** | 5 ธีม, 4 Heatmap, Commit Graph SVG, Diff Split/Unified + Merge Commit & 3-dot PR Diff, Local PR Gate ที่ดึงผล `undocy-review` จริง, Safe Command Runner, และ `.venv` แยกใน Hub |
| **Offline-First 2 ภาษา (TH / EN)** | `i18n/en.json ↔ th.json` ครบ `580/580` keys (รวม Studio 9 หมวด `396` keys) พร้อมฟอนต์ **Mitr** ฝังในตัว และ `DOCy Code Radar` สลับไทย/อังกฤษแบบซิงก์ |

---

## ทัวร์หน้าจอจริง (Dark / Light & Animated GIF)

### 1. หน้าแรก (Home Hub) & ระบบ Static Save

หน้าแรกแสดงเฉพาะโปรเจกต์จริงที่ลงทะเบียนใน Hub (ปิด mock preview ใน production build เรียบร้อย) มาพร้อมฉาก **Lakeside Cove** พิกเซลอาร์ตเล่นอัตโนมัติหลังน้องหมานอน, แถบ Hero + เครื่องมือปักหมุดด้านบน ขณะที่กริดการ์ดเลื่อนแยกส่วนภายใน (`home-cards-scroll`) และแฟ้มภาษาซ้อนกันที่กางออกเมื่อวางเมาส์

<p align="center">
  <img src="assets/readme/home-lakeside-hero.gif" alt="Lakeside Cove Pixel-Art Hero" width="76%" />
</p>

---

<br />

<details>
<summary><strong>ดูเพิ่มเติม: แฟ้มซ้อนภาษา & หน้าต่างยืนยันการลบ (2 ภาพ)</strong></summary>

| แฟ้มซ้อนภาษา & การโต้ตอบบนการ์ด | หน้าต่างยืนยันการลบ (กรอบ 3:2) |
| :---: | :---: |
| <img src="assets/readme/home-dossier-stack.gif" alt="Stacked Language Dossier Cards" width="420" /> | <img src="assets/readme/home-delete-modal-dark.png" alt="Delete Confirm Modal" width="420" /> |

</details>

<br />

- **ค้นหาแบบไม่กระพริบ:** ค้นหาตาม `ชื่อโปรเจกต์ / ภาษา / พาธ` โดยกรองการ์ดในที่เดิม (ไม่รีเซ็ต KPI หรือรีสตาร์ตท้องฟ้า Lakeside) และกดสลับธีมโดยคงตำแหน่ง scroll เดิม
- **จัดระเบียบการ์ดครบมือ:** ปักหมุดสูงสุด 5 รีโพ (อยู่บนสุดเสมอ), สลับตัวนับ (`calendar` / `wheel` / `odometer`), จัดกลุ่มตามไอคอน, ลำดับกลุ่ม, ตั้งค่าแบนเนอร์/ไอคอนต่อรีโพ (modal ผูก live DOM ref สลับธีมระหว่างเปิดไม่หลุด)
- **ปุ่มลัดต่อการ์ด:** ไอคอนหนังสือเปิด **Studio**, ปุ่ม **ภาพรวม / การเชื่อมโยง / ตรวจ**, ไอคอนประแจเปิด **Deep Review**, และปุ่ม **ลบ** ที่ต้องยืนยันก่อนล้างโฟลเดอร์ Hub ของรีโพนั้น (ไม่แตะซอร์สโค้ดจริง)

---

### 2. แถบนำทาง, ธีม Dot-Matrix, เครื่องเล่นเพลง & DOCy Code Radar

แถบด้านบนรวม 7 แท็บหลัก (`หน้าแรก`, `สตูดิโอ`, `ภาพรวม`, `ผังการเชื่อมโยง`, `ตรวจสอบคุณภาพ`, `โครงสร้างข้อมูล`, `รายงาน`) พร้อมโหมดย่อ/ขยาย dock ที่ปรับรับหน้าจอ `1280px` และ `1024px` อัตโนมัติ, ปุ่มสลับภาษา `TH / EN`, ปุ่มเสียง SFX, สวิตช์ธีม **Dot-Matrix Morph** (จันทร์ ↔ อาทิตย์), ปุ่ม **สนับสนุน (Ko-fi)**, **แจ้งปัญหา (GitHub Issues)**, **เครื่องมือ (Tools Drawer)** และ **Music Deck** (SoundCloud lazy-load เฉพาะตอนเปิด พร้อมปุ่ม `ลองใหม่`/`Retry` และกรอบธีมมืด)

| เปลี่ยนธีม Dot-Matrix (Dark ↔ Light) | ลิ้นชักเครื่องมือหมุนฟันเฟือง (Tools Drawer) |
| :---: | :---: |
| <img src="assets/readme/theme-toggle.gif" alt="Dot-Matrix Theme Toggle Morph" width="420" /> | <img src="assets/readme/tools-drawer.gif" alt="Spinning Gear Tools Drawer" width="420" /> |

---

<br />

<details>
<summary><strong>ดูเพิ่มเติม: Music Deck & หน้าต่างสนับสนุน Ko-fi (2 ภาพ)</strong></summary>

| Music Deck (Dark Mode, Lazy-Load) | หน้าต่างสนับสนุน Ko-fi |
| :---: | :---: |
| <img src="assets/readme/music-deck-dark.png" alt="Music Deck Popover" width="420" /> | <img src="assets/readme/donate-modal-light.png" alt="Donate Modal Light" width="420" /> |

</details>

<br />

#### DOCy Code Radar v0.1.0 (เครื่องมือเสริมในลิ้นชัก Tools)

วิเคราะห์ SLOC และคัดกรองไฟล์โค้ดแบบออฟไลน์ ซิงก์ภาษาไทย/อังกฤษและธีมมืด/สว่างจาก Hub โดยอัตโนมัติ (ตัวเลขรีเซ็ตไว คมชัดทุกโหมด)

---

<br />

<details>
<summary><strong>ดูเพิ่มเติม: DOCy Code Radar (Dark TH / Light EN — 2 ภาพ)</strong></summary>

| DOCy Code Radar (Dark / TH) | DOCy Code Radar (Light / EN) |
| :---: | :---: |
| <img src="assets/readme/code-radar-dark-th.png" alt="DOCy Code Radar Dark TH" width="420" /> | <img src="assets/readme/code-radar-light-en.png" alt="DOCy Code Radar Light EN" width="420" /> |

</details>

---

### <img src="assets/icons/brass-gauges-panel.png" alt="" width="34" align="absmiddle" /> 3. ภาพรวมสุขภาพโค้ด (Overview Option A3 & Polar Rose)

รวมคะแนนสุขภาพโค้ด **6 มิติ (น้ำหนักรวม 100%)**: **การเชื่อมโยง 25%** · **คุณภาพ 20%** · **ความปลอดภัย 20%** · **การผูกติด 15%** · **ชุดทดสอบ 10%** · **เอกสาร 10%** แสดงด้วยกราฟ **Polar Rose 340×340** ที่บานออกจากจุดศูนย์กลางอย่างนุ่มนวล, ชิปจำนวนไฟล์และ `SLOC` รวม (`files_scanned` · `total_loc`), เกณฑ์สีเอกภาพ (`50 / 75`, ผ่าน WCAG AA ทั้ง Dark และ Light), และการจัดอันดับจุดอ่อนที่สุดด้วย **weighted drag** `(100 - score) × weight%`

<p align="center">
  <img src="assets/readme/overview-polar-rose-bloom.gif" alt="Overview Polar Rose Bloom Animation" width="420" />
</p>

---

<br />

<details>
<summary><strong>ดูเพิ่มเติม: Overview (Dark / Light — 2 ภาพ)</strong></summary>

| Overview (Dark Mode) | Overview (Light Mode) |
| :---: | :---: |
| <img src="assets/readme/overview-dark.png" alt="Overview Dark Mode" width="420" /> | <img src="assets/readme/overview-light.png" alt="Overview Light Mode" width="420" /> |

</details>

<br />

- **ทางลัดตรงจุด:** คลิกกลีบ Polar Rose, แถวมิติคะแนน, หรือปุ่มลัดในตาราง Hotspots แล้วกระโดดไปยังหมวด Audit, ไฟล์ที่คลิกใน Wiring, หรือ Studio ได้ทันที
- **Fallback อัตโนมัติ:** อ่าน IR ได้ทั้งจาก `reports/project_graph_ir.json` และ `cache/last_ir.json` (เลือกไฟล์ที่ใหม่กว่า)

---

### 4. ผังวงจรเชื่อมโยง (Trunk-Bus Circuit & Conduit Module Map)

เปลี่ยน "เส้นหมี่พันกัน" ให้เป็นผังสถาปัตยกรรมที่อ่านออกทันที **2 มุมมองเชื่อมกัน**: ค่าเริ่มต้นคือ **Trunk-Bus Circuit 90°** (ท่อน้ำเงิน **`CALLERS (IN)`** ซ้าย, ท่อสีอำพัน **`TARGETS (OUT)`** ขวา, โค้งแดงด้านบน **`Cycle Return`**, คำนวณ **Blast Radius** ด้วย reverse BFS) และสลับเป็น **Conduit Module Map** ที่จัดกลุ่มทั้งโปรเจกต์เป็นท่อเชื่อมระดับโมดูลแนวตั้งพร้อมเจาะลงไฟล์จริงได้ในคลิกเดียว

<p align="center">
  <img src="assets/readme/wiring-node-switch.gif" alt="Wiring Circuit Node Switching Animation" width="82%" />
</p>

---

<br />

<details>
<summary><strong>ดูเพิ่มเติม: Trunk-Bus Circuit (Dark / Light — 2 ภาพ)</strong></summary>

| Trunk-Bus Circuit (Dark) | Trunk-Bus Circuit (Light) |
| :---: | :---: |
| <img src="assets/readme/wiring-circuit-dark.png" alt="Wiring Circuit Dark" width="420" /> | <img src="assets/readme/wiring-circuit-light.png" alt="Wiring Circuit Light" width="420" /> |

</details>

<br />

---

<br />

<p align="center">
  <img src="assets/readme/wiring-conduit-map.gif" alt="Conduit Module Dependency Map Interaction" width="82%" />
</p>

---

<br />

<details>
<summary><strong>ดูเพิ่มเติม: Conduit Module Map & โหมดเลือกโมดูล (Dark — 2 ภาพ)</strong></summary>

| Conduit Module Map (Dark) | Conduit Module Map — เลือกโมดูล (Dark) |
| :---: | :---: |
| <img src="assets/readme/wiring-conduit-dark.png" alt="Conduit Module Map Dark" width="420" /> | <img src="assets/readme/wiring-conduit-selected-dark.png" alt="Conduit Module Map Selected Module Dark" width="420" /> |

</details>

---

<details>
<summary><strong>ดูเพิ่มเติม: Conduit Module Map (Light) & ค้นหาไฟล์ด่วน Quick-Jump (2 ภาพ)</strong></summary>

| Conduit Module Map (Light) | ค้นหาไฟล์ด่วน (Quick-Jump & Parent Disambiguation) |
| :---: | :---: |
| <img src="assets/readme/wiring-conduit-light.png" alt="Conduit Module Map Light" width="420" /> | <img src="assets/readme/wiring-quickjump-dark.png" alt="Wiring Quick-Jump Dropdown" width="420" /> |

</details>

<br />

> *แผนที่รวมเดิมแบบเส้นหมี่ 2D (WebGPU/Canvas) ถูกแทนที่ด้วย **Conduit Module Map** (SVG multi-layer ไร้ dependency ภายนอก) สูงสุด **8 โมดูลแกนกลาง** พร้อมสีท่อ **4 โทน (`Aurora` / `Ember` / `Cobalt` / `Orchid`)**, โหมด **`เน้นวนซ้ำ`** ที่คัดเฉพาะท่อแดง Bypass พร้อมป้ายจำนวนขอบ, เปลี่ยนธีม Dark/Light ได้ทันทีโดยไม่รีเซ็ตสีท่อหรือโมดูลที่เลือก, และเลื่อนแนวตั้งอัตโนมัติบนหน้าจอแคบ*

- **กรองก่อนตัดเพดาน 400 โหนด:** ตัวกรองภาษาและสถานะ (`wired`, `cycle`, `orphan_file`, `dead_export`, `test_only`) ประมวลผลที่ฝั่ง Rust ก่อนจัดอันดับ/ตัดเพดาน ไฟล์กำพร้าไม่ถูกกลืนหาย และชิป `ทั้งหมด` แสดงจำนวนโหนดจริงทั้งรีโพ
- **Inspector ปักหมุดครบมือ:** หัวและท้าย (`เปิดไฟล์` / `คัดลอกรายชื่อ` พร้อม fallback) ตรึงไม่หลุดจอ, คลิกไฟล์ในแผงขวาของ Conduit Map เพื่อกระโดดเข้า Trunk-Bus Circuit ได้ทันที, แสดงชื่อโฟลเดอร์นำหน้าเมื่อมีไฟล์ชื่อซ้ำ (เช่น `lib.rs`), คงประวัติ **`← ย้อนกลับ`** ข้ามตัวกรอง, และ Tarjan SCC คำนวณวงจรรวมทั้ง `EdgeKind::Call`

---

### <img src="assets/icons/dog-bug-detective.png" alt="" width="36" align="absmiddle" /> 5. ตรวจสอบคุณภาพ (Audit 10 มิติ) & โครงสร้างข้อมูล (Contracts)

หน้า **Audit** รวม 10 หมวดสำคัญ (`กลิ่นโค้ด`, `ไฟล์กำพร้า`, `ส่งออกไม่ได้ใช้`, `วงจรวนซ้ำ`, `ผิดเลเยอร์`, `ไฟล์ใหญ่เกิน`, `จุดเสี่ยงไร้เทส`, `Import ไม่ได้ใช้`, `โค้ดซ้ำ`, `ความลับเสี่ยง`) พร้อมตารางเลื่อนแยกส่วนที่ตรึงแถบชิป, ช่องค้นหา และปุ่มเปลี่ยนหน้า (`ก่อนหน้า` / `ถัดไป`) ไว้นิ่งตลอดเวลา

<p align="center">
  <img src="assets/readme/audit-scroll-pager.gif" alt="Audit Inner Scroll with Pinned Pager" width="80%" />
</p>

---

<br />

<details>
<summary><strong>ดูเพิ่มเติม: กลิ่นโค้ด, ความลับเสี่ยง [REDACTED] & Contracts Explorer (3 ภาพ)</strong></summary>

| กลิ่นโค้ด (Dark) | ความลับเสี่ยงพร้อม `variable_name` & `[REDACTED]` (Light) |
| :---: | :---: |
| <img src="assets/readme/audit-smells-dark.png" alt="Audit Code Smells Dark" width="420" /> | <img src="assets/readme/audit-secrets-light.png" alt="Audit Secret Findings Light" width="420" /> |

| Contracts Explorer (Inline Search + Inner Scroll + `detected_in`) |
| :---: |
| <img src="assets/readme/contracts-entities-dark.png" alt="Contracts Entities Dark" width="76%" /> |

</details>

<br />

- **ค้นหาแม่นยำขึ้น:** ค้นหาเฉพาะ **ค่าข้อความ (string values)** ไม่ค้นติดชื่อ JSON key หรือเครื่องหมายวรรคตอน พร้อมข้อความแยกชัดเจนระหว่าง "สะอาด" กับ "ไม่พบรายการที่ตรงคำค้น"
- **Contracts ครบ 4 หมวด:** `Entities`, `Routes`, `Config Keys`, และ `External Systems` (แสดงตำแหน่ง `detected_in` และช่องค้นหาในตัว) พร้อมรีเซ็ตคำค้นเมื่อสลับข้ามรีโพเพื่อไม่ให้ผลปนกัน

---

### 6. รายงาน, Analysis Logs & รีวิวเชิงลึก (Deep Code Review)

แท็บ **รายงาน** แยก 3 ส่วนชัดเจน: **ไฟล์รายงาน** (`docs`), **ประวัติการวิเคราะห์ (Log)** (`logs` — ป้ายสี `ok` / `info` / `warn` / `error` ผ่าน WCAG AA ทั้ง Dark & Light), และ **รีวิวเชิงลึก** (`review` — Option C Hybrid Spectral Bento) หัวใจหลักของการตรวจโค้ดใน Undocy

<p align="center">
  <img src="assets/readme/review-grouped-flat.gif" alt="Deep Review Grouped and Flat Toggle" width="82%" />
</p>

---

<br />

<details>
<summary><strong>ดูเพิ่มเติม: รีวิวเชิงลึก — โหมดจัดกลุ่ม (Dark / Light — 2 ภาพ)</strong></summary>

| รีวิวเชิงลึก — โหมดจัดกลุ่ม (Dark) | รีวิวเชิงลึก — โหมดจัดกลุ่ม (Light) |
| :---: | :---: |
| <img src="assets/readme/review-grouped-dark.png" alt="Deep Review Grouped Dark" width="420" /> | <img src="assets/readme/review-grouped-light.png" alt="Deep Review Grouped Light" width="420" /> |

</details>

---

<details>
<summary><strong>ดูเพิ่มเติม: รีวิวเชิงลึก — โหมดรายการดิบ (Flat) & ไฟล์รายงาน (Reports Viewer — 2 ภาพ)</strong></summary>

| รีวิวเชิงลึก — โหมดรายการดิบ (Flat) | ไฟล์รายงาน (Reports Viewer) |
| :---: | :---: |
| <img src="assets/readme/review-flat-dark.png" alt="Deep Review Flat Dark" width="420" /> | <img src="assets/readme/reports-docs-dark.png" alt="Reports Viewer Dark" width="420" /> |

</details>

---

<details>
<summary><strong>ดูเพิ่มเติม: Analysis Logs (Dark / Light — 2 ภาพ)</strong></summary>

| Analysis Logs (Dark) | Analysis Logs (Light) |
| :---: | :---: |
| <img src="assets/readme/reports-logs-dark.png" alt="Analysis Logs Dark" width="420" /> | <img src="assets/readme/reports-logs-light.png" alt="Analysis Logs Light" width="420" /> |

</details>

<br />

- **ลด Token เวลาส่งให้ AI Agent:** โหมด **Grouped** รวม findings ตาม `rule_id` พร้อมปักหมุดเคสความลับสำคัญ, คำนวณ `% ลดซ้ำ`, และปุ่ม **คัดลอกย่อให้ Agent** (Compact JSON, zero raw secrets)
- **ปรับจูนความแม่นยำ v0.1.0 รอบใหญ่:**
  - รองรับ **self-scan** โดยอนุญาต `--out` ใต้โฟลเดอร์ output ที่ถูกยกเว้น (`workspaces/` ฯลฯ) และส่ง `stderr` ที่ sanitize แล้วกลับ UI ชัดเจน
  - **`--max-critical` และ `--min-score`** ทำงานตามเกณฑ์จริงใน CI Gate
  - **ไฟล์เทส / `#[cfg(test)]`** ถูกลดน้ำหนักเป็น `0.25x` (ไม่ trigger critical cap หลอก แต่ยังรายงานครบ!)
  - **`CONC-001`** แยก scope lock ตามไฟล์/โมดูล/type (ตัด false positive ใน `golden_tn.rs`)
  - **`PAT-PY-SHELL-TRUE`** แจ้งเฉพาะเมื่อมี `shell=True` จริง, **`SEC-SQLI-001`** จับ SQL f-string/`.format()`/`%`/`+` ได้โดยตรง
  - **`SEC-TIMING-001`** ลดจาก `94 → 8` ใน self-scan (`-91.5%`), **`critical_count`** ลดจาก `43 → 0` (non-test `SEC-SECRET-001 = 0`, non-test `INV-IDX-001 = 0`, **`77/100 APPROVE_WITH_NOTES`**), **PEM redactor** จำกัดกรอบเหลือสูงสุด `47 B` (จาก `8,208 B`), **`CLONE-001`** ยกเกณฑ์ขั้นต่ำเป็น `32` tokens, และ **`redact_path`** ใช้มาตรฐานเดียวกันทุก artifact

---

### <img src="assets/icons/brass-pocket-watch.png" alt="" width="34" align="absmiddle" /> 7. Local Git Studio (Activity, Commits, Diff, Local PRs & Runner)

ทำงานกับ Git แบบ **ออฟไลน์เต็มรูปแบบ** โดยไม่ทิ้งข้อมูล Studio ในโปรเจกต์เป้าหมาย — สลับธีมหรือภาษาได้ทันที **โดยไม่ remount หน้าและไม่ลบข้อความที่ยังไม่เซฟ!**

| 4 รูปแบบ Heatmap & ช่วงเวลา (`วันนี้`/`7 วัน`/`30 วัน`/`ทั้งหมด`) | การเปลี่ยนแท็บ & Sliding Pill Thumb |
| :---: | :---: |
| <img src="assets/readme/studio-heatmap-styles.gif" alt="Studio 4 Heatmap Styles" width="420" /> | <img src="assets/readme/studio-tab-transitions.gif" alt="Studio Tab Transitions" width="420" /> |

---

<br />

<details>
<summary><strong>ดูเพิ่มเติม: ธีมหลัก Onyx (Dark) & Alabaster (Light) (2 ภาพ)</strong></summary>

| Onyx (Dark) | Alabaster (Light) |
| :---: | :---: |
| <img src="assets/readme/studio-onyx-dark.png" alt="Studio Onyx Theme" width="420" /> | <img src="assets/readme/studio-alabaster-light.png" alt="Studio Alabaster Theme" width="420" /> |

</details>

---

<details>
<summary><strong>ดูเพิ่มเติม: ธีมเสริม Brass / Steel / Ember (3 ภาพ)</strong></summary>

| Brass Theme | Steel Theme | Ember Theme |
| :---: | :---: | :---: |
| <img src="assets/readme/studio-theme-brass.png" alt="Studio Brass Theme" width="280" /> | <img src="assets/readme/studio-theme-steel.png" alt="Studio Steel Theme" width="280" /> | <img src="assets/readme/studio-theme-ember.png" alt="Studio Ember Theme" width="280" /> |

</details>

---

<details>
<summary><strong>ดูเพิ่มเติม: Heatmap Radial, Forge Ember & Commit Graph SVG (3 ภาพ)</strong></summary>

| Heatmap Radial Radar | Heatmap Forge Ember | Commit Graph SVG |
| :---: | :---: | :---: |
| <img src="assets/readme/studio-hm-radial-dark.png" alt="Heatmap Radial" width="280" /> | <img src="assets/readme/studio-hm-ember-dark.png" alt="Heatmap Ember" width="280" /> | <img src="assets/readme/studio-commits-dark.png" alt="Commit Graph SVG" width="280" /> |

</details>

---

<details>
<summary><strong>ดูเพิ่มเติม: Diff Viewer Split (Dark / Light) & Local PR Board (3 ภาพ)</strong></summary>

| Diff Viewer Split (Dark) | Diff Viewer Split (Light) | Local PR Board & Auto-Review |
| :---: | :---: | :---: |
| <img src="assets/readme/studio-diff-split-dark.png" alt="Diff Split Dark" width="280" /> | <img src="assets/readme/studio-diff-split-light.png" alt="Diff Split Light" width="280" /> | <img src="assets/readme/studio-prs-dark.png" alt="Local PR Board Dark" width="280" /> |

</details>

---

<details>
<summary><strong>ดูเพิ่มเติม: Safe Command Runner & .venv Setup Modal (2 ภาพ)</strong></summary>

| Safe Command Runner (8 Real Allowlist Presets) | `.venv` Setup Confirm Modal (แยกเก็บใน Hub) |
| :---: | :---: |
| <img src="assets/readme/studio-runner-dark.png" alt="Safe Command Runner Dark" width="420" /> | <img src="assets/readme/studio-venv-modal-light.png" alt="Venv Setup Modal Light" width="420" /> |

</details>

---

<details>
<summary><strong>ดูเพิ่มเติม: Command Palette (Ctrl+K) & Clear Cache Confirm Modal (2 ภาพ)</strong></summary>

| Command Palette (`Ctrl+K`) | Clear Cache Confirm Modal (Cancel-Safe) |
| :---: | :---: |
| <img src="assets/readme/studio-palette-dark.png" alt="Command Palette Dark" width="420" /> | <img src="assets/readme/studio-cache-modal-dark.png" alt="Clear Cache Modal Dark" width="420" /> |

</details>

<br />

- **Local PR Gate ของจริง:** `studio_auto_review` และปุ่ม PR Gate อ่าน `verdict` และ `final_score` จาก `undocy-review` จริง พร้อม diff แบบ **three-dot `base...head`** และรองรับ **merge commit** (`-m --first-parent`)
- **Runner ปลอดภัย:** ทั้ง 8 presets (`git_status`, `git_diff_stat`, `git_log_oneline`, `cargo_check`, `cargo_test`, `cargo_clippy`, `pytest`, `ruff_check`) เป็นคำสั่งจริงแบบ allowlist และคำสั่ง `cargo_*` ตรวจ `Cargo.toml` ภายในรีโพนั้นก่อนรันเสมอ

---

### 8. บันทึกงาน (GFM Journal) & File Explorer (Edit / Gutter / Undo / Image Preview)

แก้โค้ด, อ่าน Markdown/ตาราง GFM, และพรีวิวรูปโปร่งใสได้โดยตรงใน Hub พร้อมระบบป้องกันข้อมูลเสียหายระดับ production:

<p align="center">
  <img src="assets/readme/files-edit-gutter-save.gif" alt="Notepad++ Style Yellow Dirty and Green Saved Gutter" width="82%" />
</p>

---

<br />

<details>
<summary><strong>ดูเพิ่มเติม: Journal Split Mode (Dark / Light — 2 ภาพ)</strong></summary>

| Journal Split Mode (Dark) | Journal Split Mode (Light) |
| :---: | :---: |
| <img src="assets/readme/journal-split-dark.png" alt="Journal Split Dark" width="420" /> | <img src="assets/readme/journal-split-light.png" alt="Journal Split Light" width="420" /> |

</details>

---

<details>
<summary><strong>ดูเพิ่มเติม: GFM Markdown Preview (Dark / Light — 2 ภาพ)</strong></summary>

| GFM Markdown Preview (Dark) | GFM Markdown Preview (Light) |
| :---: | :---: |
| <img src="assets/readme/files-preview-dark.png" alt="GFM Preview Dark" width="420" /> | <img src="assets/readme/files-preview-light.png" alt="GFM Preview Light" width="420" /> |

</details>

---

<details>
<summary><strong>ดูเพิ่มเติม: Undo History Modal & Image Preview 2 MiB (3 ภาพ)</strong></summary>

| Undo History Modal (เก็บนอกรีโพสูงสุด 10 รอบ) | Image Preview 2 MiB (Dark Checkerboard) | Image Preview 2 MiB (Light Checkerboard) |
| :---: | :---: | :---: |
| <img src="assets/readme/files-history-modal-dark.png" alt="Undo History Modal" width="280" /> | <img src="assets/readme/files-image-dark.png" alt="Image Preview Dark" width="280" /> | <img src="assets/readme/files-image-light.png" alt="Image Preview Light" width="280" /> |

</details>

<br />

- **Notepad++ Style Gutter + Optimistic Concurrency (`BLAKE3`):** บรรทัดที่แก้ไขขึ้นแถบสีเหลือง พอกดบันทึก (`บันทึก` หรือ `Ctrl+S`) เปลี่ยนเป็นสีเขียว, รักษา line endings (**CRLF / LF**) ต้นฉบับ, เตือนก่อนสลับไฟล์เมื่อยังไม่เซฟ, และตรวจ **`expected_hash`** ก่อนเขียนลงดิสก์เพื่อกันการเขียนทับไฟล์ที่แก้จาก editor ภายนอก
- **ความปลอดภัยไฟล์เข้มงวด:** ตรวจ symlink/NTFS junction ancestor ก่อน `create_dir_all`, atomic backup-and-rollback บน Windows, บันทึก snapshot ย้อนหลังได้ 10 รอบต่อไฟล์ใต้ `<hub>/<slug>/studio/edit_history/` (ไม่รกโปรเจกต์เป้าหมาย), GFM renderer ปลอด `innerHTML` (ลิงก์ `javascript:`/`data:` แสดงเป็นข้อความธรรมดา), และรองรับพรีวิวภาพสูงสุด `2 MiB` ด้วย magic-byte sniff (สลับ `พอดีกรอบ` / `ขยาย 100%`)

---

## <img src="assets/icons/wooden-barrel-stack.png" alt="" width="40" align="absmiddle" /> สถาปัตยกรรมระบบ & เอนจิน Zero-Dependency

```mermaid
graph LR
  Client["AI Host / Antigravity / MCP Client"] <-->|"stdio JSON-RPC"| MCP["undocy-mcp (62 tools)"]
  MCP --> HubUI["Embedded Hub UI (hub.html · 2.76 MiB)"]
  MCP --> Discover["undocy-discover"]
  MCP --> Automata["undocy-automata"]
  MCP --> Harness["undocy-harness"]
  MCP --> Studio["undocy-studio"]
  MCP <-->|"Bounded Proxy + Timeout + Drop"| ReviewMCP["undocy-review-mcp (9 ur_* tools)"]
  MCP --> ReviewCLI["undocy-review CLI (23 crates · 0 external deps)"]
  Discover --> HubDir["Workspace Hub (isolated from target repo)"]
  Studio --> HubDir
  ReviewCLI --> HubDir
```

- **Main Workspace (`5` Rust Crates — 70 ไฟล์ / 52,270 LOC):**
  - `undocy-automata` — Active Automaton Learning, conformance checking, differential verification
  - `undocy-discover` — tree-sitter AST discovery (Python, Rust, PyO3 + JS/TS/TSX best-effort), Tarjan SCC, contracts, health scoring, atomic `ui_prefs.json` + `last_state` Static Save
  - `undocy-harness` — Isolated trace probing, quarantine audit, secret guard
  - `undocy-studio` — Local Git engine, 3-dot PR diff, merge commit diff, commit heatmap, safe allowlist runner, `.venv` isolation, atomic repo file editor & BLAKE3 hash guard
  - `undocy-mcp` — Unified MCP stdio gateway (`62` tools, embedded `hub.html`, bounded `review_proxy`)
- **Zero-Dependency Code Review Engine (`undocy-review/` — `23` Rust Crates):**
  - `Cargo.lock` มี **`0` `source =` external crates**, บังคับ `unsafe_code = "forbid"` และ `clippy::unwrap_used = "deny"`
  - แยกความรับผิดชอบชัดเจนตั้งแต่ `ur-lexer`, `ur-parser-py`, `ur-parser-rs`, `ur-ir`, `ur-graph`, `ur-taint`, `ur-ownership`, `ur-invariant`, `ur-clones`, `ur-effects`, `ur-rules`, `ur-redact`, `ur-verdict`, `ur-poc`, `ur-dossier`, `ur-diff`, `ur-export`, `ur-pool`, `ur-sha256`, `ur-fs`, `ur-core`, `ur-cli`, จนถึง `ur-mcp`
- **ความมั่นคงของซอร์สโค้ดหลัก:** จาก static audit บนโค้ด production ของ 5 crates หลักพบ **`0` `.unwrap()`**, **`0` `.expect()`**, **`0` `panic!`**, **`0` `TODO`/`FIXME`**, และ `4/5` crates บังคับ `#![forbid(unsafe_code)]`

---

## <img src="assets/icons/dog-glasses-typewriter.png" alt="" width="42" align="absmiddle" /> รายการเครื่องมือ MCP & Resources

เซิร์ฟเวอร์ MCP ตัวเดียว (`undocy`) ให้บริการครบทั้งหมด — **ลงทะเบียนแค่ 1 entry `"undocy"`** ไม่ต้องตั้งค่า `undocy-review` แยก:

- **`23` Model-Visible Tools:** `14` core `undocy_*` + `9` proxied `ur_*`
- **`39` App-Only Tools (`undocy_app_*`):** แบ็กเอนด์ของ Embedded Hub UI (รวมการ์ด `+` `undocy_app_add_project` / `undocy_app_pick_folder`), Deep Review (รวม `undocy_app_generate_badge` สร้าง SVG Badge + `REPORT.md` + SHA-256 `manifest.json`), File Explorer (รวม `undocy_app_studio_fs_history`), และ Local Git Studio (`_meta.ui.visibility: ["app"]`)
- **รวม `62` รายการใน `tools/list`**, **`5` static resources** (`4` `undocy://workspace/*` + `ui://undocy/hub.html`), **`3` session templates**, และ **`4` prompts**

<details>
<summary><strong>ดูรายการเครื่องมือ Model-Visible ทั้งหมด (23 Tools)</strong></summary>

| Tool | กลุ่ม | หน้าที่หลัก |
| :--- | :---: | :--- |
| `undocy_workspace_manifest` | Static | Turn-0 manifest, health, hotspots, PyO3 links และตำแหน่ง Hub (`focus`, `force_rescan`) |
| `undocy_analyze_wiring` | Static | แผนผัง import/call, Tarjan SCC cycles, orphans, dead exports, `possible_dynamic`, layer violations, smells, duplicates, config drift, `[REDACTED]` secrets |
| `undocy_impact_analysis` | Static | วิเคราะห์ Blast Radius ก่อนแก้โค้ด (`upstream` / `downstream` / `both`, `max_depth: 1..=10`) |
| `undocy_export_report` | Static | สร้างรายงาน Markdown/TXT 9 ไฟล์ + `AI_CONTEXT.md` (≤ 10 KiB) + offline `index.html` + `project_graph_ir.json` ลงใน Hub |
| `undocy_open_hub` | UI Hub | เปิดหน้า **Undocy Hub** MCP App UI (`slug?`, `view?`) ครบทั้งกราฟ รีวิวเชิงลึก และ Local Git Studio |
| `undocy_propose_alphabet` | Behavioral | เสนอชุด action (`Σ`), AST literals และกลยุทธ์ reset/quarantine |
| `undocy_learn_automaton` | Behavioral | เรียนรู้ Mealy state machine ด้วย TTT (`coverage_wp` / `wp` / `random`) ภายใต้ quarantine |
| `undocy_query_model` | Behavioral | ค้นหา `shortest_path` / `simulate` / `reachable_from` / `state_info` โดยไม่รัน target ซ้ำ |
| `undocy_hunt_anomalies` | Behavioral | ตรวจจับความผิดปกติ 5 รูปแบบพร้อม replay ยืนยันสด (`verify_live`) |
| `undocy_diff_behavior` | Behavioral | เปรียบเทียบพฤติกรรม 2 session (เช่น Python vs Rust rewrite) พร้อม minimal witnesses |
| `undocy_probe_trace` | Behavioral | รัน trace เฉพาะจุดพร้อมตรวจ flakiness (`repeat_flakiness_check: 1..=10`) |
| `undocy_refine_abstraction` | Behavioral | แยก parameter class (CEGAR) แล้วเรียนรู้ต่อ |
| `undocy_synthesize_artifacts` | Behavioral | สร้าง `mermaid`, `markdown_spec`, `pytest`, `rust_test`, และ `openapi_draft` |
| `undocy_quarantine_audit` | Behavioral | ตรวจสอบ side effects ที่ถูกกักกัน (fs write, egress, subprocess, env reads) |
| `ur_health_summary` | Review | สรุปผลรีวิว 5 เสา, raw/final score, critical-cap และ top 10 hotspots |
| `ur_query_findings` | Review | ค้นหา findings แบบ `[REDACTED]` กรองตาม `pillar`, `severity`, `file_glob`, `limit` |
| `ur_trace_taint` | Review | แกะเส้นทาง taint propagation ของ `fingerprint` จาก `review_threads.jsonl` |
| `ur_explain_cycle` | Review | อธิบายวงจร SCC (`scc_id`) พร้อมเส้นตัดที่แนะนำ (`cut edge`) และ layer violations |
| `ur_what_if_fix` | Review | จำลองคะแนนและ verdict ที่เปลี่ยนไปก่อนลงมือแก้จริง |
| `ur_prove_fix` | Review | ตรวจพิสูจน์การแก้ระหว่าง snapshot `before_dir` กับ `after_dir` พร้อม anti-cheat checks |
| `ur_clone_clusters` | Review | รวมกลุ่มโค้ดคล้าย/ซ้ำแบบ Jaccard (`min_similarity`, `limit`) |
| `ur_get_dossier` | Review | ดึงคู่มืออธิบายสาเหตุ ผลกระทบ และวิธีแก้ของ `rule_id` |
| `ur_synthesize_poc` | Review | สร้าง witness PoC แบบ read-only & redacted (ไม่รันโค้ดจริง) |

</details>

---

<details>
<summary><strong>ดูรายการ Resource URIs ทั้งหมด (5 Static + 3 Template)</strong></summary>

| Resource URI | ประเภท | ข้อมูล |
| :--- | :---: | :--- |
| `undocy://workspace/manifest` | Static | Turn-0 manifest, targets, health summary, hotspots |
| `undocy://workspace/wiring` | Static | กราฟ nodes/edges, SCC cycles, orphans, dead exports, layer violations |
| `undocy://workspace/contracts` | Static | Entities, routes, config keys, `config_drift`, `external_systems` |
| `undocy://workspace/health` | Static | คะแนนสุขภาพ `0..=100`, `delta`, `hub_dir`, จำนวน findings |
| `ui://undocy/hub.html` | Static | Bundle UI ของ Embedded MCP App Hub |
| `undocy://session/{id}/automaton` | Template | โมเดล Mealy machine ที่เรียนรู้แล้วและ metrics |
| `undocy://session/{id}/anomalies` | Template | รายการ anomalies พร้อม `minimal_repro_sequence` |
| `undocy://session/{id}/witnesses` | Template | Differential witnesses จาก `undocy_diff_behavior` |

</details>

---

## ติดตั้งด้วย AI Agent (One-Shot Prompt)

คัดลอกคำสั่งด้านล่างไปวางให้ AI Agent ติดตั้งให้อัตโนมัติได้ทันที (รองรับ **Windows 11 x64** และ **Linux x86_64** — พร้อมตั้งค่า MCP Server + คัดลอก **Companion Skill `skills/undocy-archaeologist/`** ครบในรอบเดียว!)

### วิธีที่ 0 — ติดตั้งด้วยไฟล์ `.exe` (Windows x64 Installer · แนะนำสำหรับใช้งานทั่วไป)

ดาวน์โหลด **`Undocy-Setup-0.1.1-x64.exe`** จากหน้า [GitHub Releases (`v0.1.1`)](https://github.com/xTanTHaix/Undocy/releases/tag/v0.1.1) แล้วรันติดตั้งได้ทันที (**ไม่ต้องใช้สิทธิ์ Admin** และตรวจ checksum ได้จาก `SHA256SUMS.txt`):

- **ติดตั้งแบบ Per-User & Isolated:** ลงไว้ที่ `%LOCALAPPDATA%\Programs\Undocy` (รวม `UndocyHub.exe`, `bin\{undocy-mcp.exe, undocy-review.exe, undocy-review-mcp.exe}`, `mcp_app/dist/hub.html`, `i18n/`, `skills/undocy-archaeologist/`, และ `README`/`INSTALL-*.md`)
- **ตัวเลือกเสริม (ปิดเป็นค่าเริ่มต้น):** สร้างไอคอน **Desktop** และเพิ่ม `{app}\bin` เข้า **User `PATH`** เพื่อเรียกใช้ผ่าน MCP/CLI ได้สะดวก *(ลบคืนให้อัตโนมัติตอนถอนการติดตั้ง)*
- **ถอนการติดตั้งสะอาด:** มี Start Menu shortcut และ **`unins000.exe`** ถอนโปรแกรมออกได้หมดจดโดยไม่แตะรีโปที่เคยวิเคราะห์
- **สำหรับ Linux x86_64 / Portable:** ดาวน์โหลด `undocy-v0.1.1-linux-x64.tar.gz` หรือ `undocy-v0.1.1-windows-x64.zip` จากหน้า Release เดียวกัน

### วิธีที่ 1 — ติดตั้งเป็น Plugin บน Google Antigravity

> อ้างอิงคู่มือเต็ม: [`INSTALL-ANTIGRAVITY.md`](INSTALL-ANTIGRAVITY.md)

<p align="center">
  <img src="assets/readme/antigravity-sidepane-radar.png" alt="Undocy Hub running inside Google Antigravity side pane" width="840" />
  <br />
  <sub><em>ตัวอย่างการใช้งานจริง: <strong>Undocy Hub (DOCy Code Radar)</strong> เปิดคู่แชตภายใน Google Antigravity side pane</em></sub>
</p>

```text
กรุณาติดตั้ง Undocy 0.1.1 (schema 0.1.0b, Pure MCP-Only, 23 model-visible / 62 total tools, Embedded Hub + Local Git Studio) เป็น Google Antigravity plugin ตามขั้นตอนในไฟล์ INSTALL-ANTIGRAVITY.md ของรีโพ https://github.com/xTanTHaix/Undocy
1. ตรวจ OS (รองรับ Windows 11 x64 และ Linux x86_64), Python 3.12+ และไบนารี undocy-mcp (ถ้าไม่มีให้ build จากซอร์สด้วย Rust >= 1.88)
2. สร้างโฟลเดอร์ plugin `undocy` พร้อม plugin.json, mcp_config.json (ลงทะเบียนเฉพาะ server "undocy" ตัวเดียว เพราะ ur_* ถูก proxy ข้างในแล้ว), และคัดลอก skills/undocy-archaeologist/ ทั้งโฟลเดอร์ (รวม references/)
3. ตรวจ Zero-CLI contract (undocy-mcp scan -> exit 2, stdout 0 bytes) และทดสอบ MCP handshake ว่าได้ครบ 62 tools / 5 static + 3 template resources / 4 prompts
4. แจ้งให้ฉัน Restart หรือกด Ctrl+R เพื่อเปิดใช้งาน plugin undocy (pywebview>=5.0 ใน requirements-plugin.txt เป็น optional เฉพาะถ้าจะเปิด desktop/hub_app.py แยกต่างหาก)
```

### วิธีที่ 2 — ติดตั้งกับ AI Agent Harness อื่น ๆ (Claude Code, Cursor, Windsurf, OpenCode ฯลฯ)

> อ้างอิงคู่มือเต็ม: [`INSTALL-MCP.md`](INSTALL-MCP.md)

```text
กรุณาติดตั้ง Undocy 0.1.1 (schema 0.1.0b, Pure MCP-Only, 23 model-visible / 62 total tools, Embedded Hub + Local Git Studio) พร้อม companion skill ลงใน agent harness ที่คุณกำลังทำงานอยู่ ตามขั้นตอนในไฟล์ INSTALL-MCP.md ของรีโพ https://github.com/xTanTHaix/Undocy
1. ตรวจ OS, Python 3.12+ และเตรียมไบนารี undocy-mcp (Windows/Linux)
2. แสดง path ไฟล์ config MCP และ JSON ที่จะผสาน (ลงทะเบียนเฉพาะ "undocy" ตัวเดียว และใช้ "args": [] เสมอถ้าเรียกไบนารีตรง) เพื่อขออนุญาตฉันก่อนแก้ไข
3. คัดลอก skills/undocy-archaeologist/ ทั้งโฟลเดอร์ (รวม SKILL.md และ references/) ไปยังโฟลเดอร์ skills ของ harness นี้
4. ตรวจ Zero-CLI contract (exit 2, stdout 0 bytes) และ MCP handshake (62 tools, 5 static + 3 template resources, 4 prompts) แล้วแจ้งฉันเมื่อเสร็จ
```

---

## <img src="assets/icons/dog-toolbox-scarf.png" alt="" width="42" align="absmiddle" /> ติดตั้งแบบ Manual, Companion Skill & Build จากซอร์ส

### ข้อกำหนดของระบบ
- **ระบบปฏิบัติการที่รองรับอย่างเป็นทางการ:** **Windows 11 x64** และ **Linux x86_64** *(ยังไม่ได้ทดสอบ/รับรอง macOS)*
- **ภาษาเป้าหมาย:** **Python 3.12+** (สำหรับ PEP 669 `sys.monitoring` live probing), **Rust**, และ **PyO3** bridges *(JS/TS/TSX เป็น static AST แบบ best-effort ไม่มี live probe driver)*
- **ถ้า Build จากซอร์สโค้ด:** **Rust `>= 1.88`** (Edition 2024) + C compiler (`mingw-w64` `gcc` / MSVC Build Tools บน Windows หรือ `gcc`/`clang` บน Linux) สำหรับ `tree-sitter` และ **Node.js** เฉพาะตอน rebuild UI (`scripts/build_ui.ps1`)

<details>
<summary><strong>1. สร้างไบนารีจากซอร์ส (Windows PowerShell / Linux)</strong></summary>

```powershell
# 1. (ถ้าแก้ UI) Bundle hub.html แบบ Zero External Runtime Deps
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build_ui.ps1

# 2. Build MCP server หลัก (ฝัง hub.html ข้างใน)
cargo build --release -p undocy-mcp

# 3. Build Zero-Dependency Code Review Engine (CLI + MCP proxy)
Push-Location .\undocy-review
cargo build --release -p ur-cli -p ur-mcp
Pop-Location
```

*(บน Linux ใช้ `CARGO_TARGET_DIR=target-linux cargo build --release -p undocy-mcp`)*

</details>

---

<details>
<summary><strong>2. ตั้งค่า <code>mcp_config.json</code> (Option A / Option B)</strong></summary>

**Option A — แนะนำ (`mcp_bridge.py`, Python 3.12+):** ค้นหาไบนารีให้อัตโนมัติ

```json
{
  "mcpServers": {
    "undocy": {
      "command": "python",
      "args": ["<INSTALL_DIR>/mcp_bridge.py"],
      "env": {
        "UNDOCY_WORKSPACE_HOME": "<HUB_DIR>"
      }
    }
  }
}
```

**Option B — เรียกไบนารีโดยตรง (ไม่ต้องใช้ Python สำหรับ transport):** *ต้องใช้ `"args": []` เสมอ (Zero-CLI contract)*

```json
{
  "mcpServers": {
    "undocy": {
      "command": "<PATH_TO_UNDOCY_MCP_BINARY>",
      "args": [],
      "env": {
        "UNDOCY_WORKSPACE_HOME": "<HUB_DIR>"
      }
    }
  }
}
```

</details>

---

<details>
<summary><strong>3. ติดตั้ง Companion Skill (<code>skills/undocy-archaeologist/</code>)</strong></summary>

คัดลอกทั้งโฟลเดอร์ `skills/undocy-archaeologist/` (รวม `SKILL.md` และ `references/`) ไปวางในโฟลเดอร์ skills ของ harness เพื่อให้ AI Agent รู้ workflow ทั้ง 3 Track (Static Wiring, Behavioral Automaton Learning, และ Deep Code Review `ur_*` + Hub UI):

- **Google Antigravity:** `%USERPROFILE%\.gemini\config\plugins\undocy\skills\undocy-archaeologist\` (Windows) หรือ `~/.gemini/config/plugins/undocy/skills/undocy-archaeologist/` (Linux)
- **Claude Code:** `~/.claude/skills/undocy-archaeologist/`
- **Agent อื่น ๆ:** โฟลเดอร์ skills ของ harness นั้น (เช่น `.agent/skills/undocy-archaeologist/`)

</details>

### 4. ตรวจสอบหลังติดตั้ง (Read-Only Smoke Check)

- **Zero-CLI Contract:** รัน `<PATH_TO_UNDOCY_MCP_BINARY> scan` ต้องคืน exit code `2` และ `stdout` ว่าง `0` bytes
- **MCP Handshake:** ส่ง `initialize` → `tools/list` / `resources/list` / `prompts/list` ต้องพบ `serverInfo.name = "undocy"`, `62` tools (`23` model-visible + `39` app-only), `5` static + `3` template resources, และ `4` prompts
- **Zero Target-Repo Pollution:** เมื่อสแกนโปรเจกต์ ต้องไม่มีโฟลเดอร์ `.undocy/` โผล่ในโปรเจกต์เป้าหมาย

### ตัวแปร Environment สำคัญ

| ตัวแปร | ความหมาย |
| :--- | :--- |
| `UNDOCY_WORKSPACE_HOME` | กำหนดโฟลเดอร์ Workspace Hub ส่วนกลาง (ค่าเริ่มต้น: `<install_root>/workspaces` และ fallback ไป `~/Undocy-Workspaces` หรือ temp dir) |
| `UNDOCY_APP_HTML` | ชี้ไฟล์ `mcp_app/dist/hub.html` (≤ 10 MiB) เพื่อวนพัฒนา UI โดยไม่ต้อง build Rust ใหม่ |
| `UNDOCY_MCP_BIN` | กำหนด path ไบนารี `undocy-mcp` เอง (ใช้โดย `mcp_bridge.py` และ `desktop/`) |
| `UNDOCY_REVIEW_BIN` | กำหนด path ไบนารี `undocy-review` เอง |

### Optional Standalone Desktop Shell (`desktop/`)

สำหรับคนที่ไม่ใช้ Embedded MCP App Hub — **`pywebview>=5.0`** ใน [`requirements-plugin.txt`](requirements-plugin.txt) และ [`desktop/requirements.txt`](desktop/requirements.txt) เป็น dependency แบบ **optional** (ไม่จำเป็นสำหรับ MCP/Embedded Hub) ใช้เฉพาะเมื่อเปิด `desktop/hub_app.py`:

```powershell
python -m venv desktop\.venv
.\desktop\.venv\Scripts\python.exe -m pip install -r desktop\requirements.txt
.\desktop\run.ps1
```

---

## ตัวอย่างคำสั่งใช้งานจริง (Suggested Prompts)

คัดลอกไปสั่ง AI Agent หลังติดตั้งเสร็จได้ทันที:

- *"เปิด Undocy Hub"* → เรียก `undocy_open_hub` เพื่อดูโปรเจกต์ทั้งหมด กราฟเชื่อมโยง รีวิวเชิงลึก และ Local Git Studio
- *"วิเคราะห์โปรเจกต์นี้ หา cycles, orphans, dead exports, config drift และ export รายงาน + offline `index.html` ลง Undocy Hub"*
- *"เช็ก blast radius ก่อนแก้ไฟล์ `crates/undocy-mcp/src/mcp_app.rs` ว่ากระทบอะไรบ้าง"*
- *"สรุปผล Deep Code Review (`ur_health_summary`) และดึงปัญหาระดับ `high`/`critical` พร้อมจำลองคะแนนถ้าแก้จุดสำคัญด้วย `ur_what_if_fix`"*
- *"เรียนรู้ behavioral state machine ของโมดูลนี้ หา anomalies แล้วสังเคราะห์ `pytest` regression tests ให้หน่อย"*

---

## <img src="assets/icons/dog-trophy-paw.png" alt="" width="40" align="absmiddle" /> ผลทดสอบที่ยืนยันแล้ว (v0.1.1)

<details>
<summary><strong>ดูผลทดสอบที่ยืนยันแล้ว (v0.1.1 Test Matrix)</strong></summary>

| ชุดทดสอบ | ผลลัพธ์จริง (Windows 11 x64) |
| :--- | :--- |
| **Main Rust Lib + Bin (5 crates)** | `cargo fmt --check` exit `0` · `clippy -D warnings` exit `0` · **`205 passed; 0 failed`** (`177` unit + `28` integration) |
| **Integration Suites** | `suite_mcp_protocol_e2e` **`6/6`** (fuzz schema ครบ **62 tools** + `add_project` + `last_state` + `rescan_slug` + `target/` guard) · `suite_discover_rust_py` **`3/3`** · `suite_analyzer_workspace` **`6/6`** |
| **`undocy-review` (23 crates, 0 external deps)** | `fmt` `0` · `clippy -D warnings` `0` · **`320 passed; 0 failed`** · self-scan: **`APPROVE_WITH_NOTES · 77/100 · critical=0`**, non-test `INV-IDX-001 = 0`, non-test `SEC-SECRET-001 = 0` (`golden_tp.rs:47` ยังตรวจเจอ) |
| **Desktop Wrapper (`desktop/tests/`)** | Unified Embedded Hub mode (`--legacy-ui` fallback) · `python -m pytest` **`187 passed`** · `ruff check mcp_bridge.py desktop` **ผ่าน 100%** · `--selftest` read-only exit `0` |
| **i18n (`en.json ↔ th.json`)** | **`580/580` keys** (`22` sections, รวม Studio `396` keys, `0` missing, `0` `{placeholder}` mismatch) · `DOCy Code Radar` embedded `I18N`: **`70/70`** |
| **Embedded Hub Bundle (`hub.html`)** | **`2,897,685` bytes (`2.76 MiB`)** · ฝังในทั้ง Windows & Linux `undocy-mcp` release builds |
| **Linux x86_64 Release (`rust:bookworm` / `rustc 1.100.1`)** | `target-linux/release/undocy-mcp` (`18.84 MB`) · `ur-cli` (`3.63 MB`) · `ur-mcp` (`1.03 MB`) · Zero-CLI exit `2` (`0` B stdout) · Handshake `0.02s`: **`62` tools (`23` model-visible / `39` app-only)** |

</details>

---

## ขนาดโค้ดเบส (Codebase Breakdown · v0.1.1)

<details>
<summary><strong>ดูสถิติภาษาและบรรทัดโค้ดจริง (Pure SLOC · v0.1.0 baseline — 286 ไฟล์ / 163,230 SLOC)</strong></summary>

| Language | Files | Pure SLOC | Share |
| :--- | ---: | ---: | ---: |
| Rust | 193 | 116,158 | 71.2% |
| TypeScript | 21 | 20,792 | 12.7% |
| CSS / SCSS | 7 | 11,735 | 7.2% |
| Python | 38 | 6,857 | 4.2% |
| JavaScript | 21 | 4,558 | 2.8% |
| HTML | 3 | 2,986 | 1.8% |
| Shell | 2 | 136 | 0.1% |
| React TSX | 1 | 8 | 0.0% |
| **Total (v0.1.0)** | **286** | **163,230** | **100.0%** |

</details>

---

## <img src="assets/icons/warning-bell-triangle.png" alt="" width="38" align="absmiddle" /> ข้อจำกัดที่ทราบ (Known Limitations)

- **Music Deck (Optional Online Feature):** ฟีเจอร์เล่นเพลง SoundCloud และลิงก์ Ko-fi / GitHub Issues โหลดแบบ lazy เมื่อผู้ใช้กดเปิดเท่านั้น (แกนวิเคราะห์โค้ด, Hub, Review และ Studio ทำงานแบบออฟไลน์ 100%)
- *(หมายเหตุการเก็บงาน v0.1.0: ข้อจำกัดเดิมทั้ง 4 ข้อ — Self-scan `INV-IDX-001` / `SEC-SECRET-001`, Standalone Desktop Parity via Unified Embedded Hub, Studio & Legacy Views `i18n/*.json` consolidation, และ Linux x86_64 release builds — แก้ไขและทดสอบผ่านครบทั้งหมดแล้ว)*

---

<a id="changelog"></a>
## 📜 Changelog

<table width="100%">
<tr>
<td colspan="2" valign="top">
<details>
<summary><strong>0.1.1 (v0.1.1)</strong></summary>

**รุ่นแก้บั๊ก (Bug-Fix Patch): แก้ปุ่ม Refresh และ Add/Re-add ไม่อัปเดตข้อมูลล่าสุด (`BUG-001` / `BUG-002`), เพิ่มตัวกรองกันรีโปขยะโผล่เองตอน Turn-0 (`BUG-003`), และเพิ่มคู่มือติดตั้งผ่าน Windows `.exe` Installer**

- **Real Rescan on Refresh (`BUG-001`):** ขยาย `undocy_app_hub_status` รองรับ `rescan_slug` (คงจำนวน `23` model-visible / `39` app-only / `62` total tools เท่าเดิม) เชื่อม `#btn-refresh` และ `#btn-overview-refresh` ให้สแกนไฟล์ล่าสุดจริง, ล้าง `graphLangsCache` / `graphCycleCountCache`, และปรับ `read_project_ir()` ให้เลือก `cache/last_ir.json` เมื่อ `mtime` เท่ากัน (`ct >= rt`)
- **Add / Re-add / Delete Live Sync (`BUG-002`):** รวม flow สแกนไว้ใน `rescan_project_workspace()` เดียวกัน, ตัด prefix `\\?\` บน Windows ก่อนสแกน, คง delta เมื่อสแกนซ้ำ, ลบ `cache/last_ir.json` เก่าและรีเซ็ต metadata เป็น `0` เมื่อรีโปไม่เหลือไฟล์ซอร์ส, และ sync `EngineContext` + re-arm `WorkspaceWatcher` หลัง add/re-add/refresh
- **Turn-0 Root Guard & Ancestor Normalization (`BUG-003`):** เพิ่ม `classify_auto_root()` ใน `roots.rs` กันการ auto-scan / auto-register โฟลเดอร์ที่ไม่ใช่โปรเจกต์ (`filesystem_root`, `user_home_directory`, `hub_dir`, `system_dir`, `app_config_dir`, `app_install_dir` เช่น Electron, `app_version_dir`, และ `ignored_build_dir` เช่น `target/`), เดินขึ้นหา ancestor ที่ลงทะเบียนไว้แล้วหรือ `.git` root แทนแตกการ์ดโฟลเดอร์ย่อย, และแยก log `turn0_auto_scan` ออกจาก `undocy_workspace_manifest`
- **Windows x64 Installer Documentation:** เพิ่มขั้นตอนติดตั้ง **`Undocy-Setup-0.1.1-x64.exe`** (Per-User, ไม่ต้อง Admin, พร้อม `unins000.exe`) และลิงก์ดาวน์โหลดพร้อม `SHA256SUMS.txt`

</details>
</td>
</tr>
<tr>
<td colspan="2" valign="top">
<details>
<summary><strong>0.1.0 (v0.1.0)</strong></summary>

**รุ่นเปิดตัวแรก: Pure MCP-Only Codebase Archaeology & Review (`23` model-visible / `39` app-only / `62` total tools), Embedded SEP-1865 Hub UI, Zero-Dep `undocy-review` (23 crates), Local Git Studio, Verifiable SVG Badge, Unified Standalone Desktop & Linux/Windows Releases**

- **Unified Pure-MCP Server (`undocy-mcp` + `undocy-review` proxy):** `14` core `undocy_*` + `9` proxied `ur_*` + `39` app-only `undocy_app_*`, `5` static + `3` template resources, `4` prompts, Zero-CLI contract (exit `2`, `0 B` stdout)
- **Embedded Hub & Local Git Studio (`hub.html`):** Home (Static Save 33 ฟิลด์), Overview A3 + Polar Rose, Wiring Circuit & Conduit Module Map, Audit 10 มิติ, Contracts, Deep Review + Badge Export (`SHA-256`), Journal, File Explorer (Undo 10 รอบ + image preview), `DOCy Code Radar` (TH/EN)
- **Cross-Platform & CI:** รองรับ Windows 11 x64 (`Undocy-Setup-0.1.0-x64.exe`, `.zip`) และ Linux x86_64 (`.tar.gz`), GitHub Actions CI เขียวครบ `7/7` (รวม SonarCloud `BUG: 0`), `pytest 187 passed`, `undocy-review 320 passed`, สัญญาอนุญาต MIT ครบทุก crate

</details>
</td>
</tr>
</table>

---

## <img src="assets/icons/dog-star.png" alt="" width="38" align="absmiddle" /> การมีส่วนร่วม, สนับสนุน & ใบอนุญาต

- แจ้งบั๊กหรือเสนอฟีเจอร์ได้ที่ [GitHub Issues](https://github.com/xTanTHaix/Undocy/issues)
- แนวทางการพัฒนา: [`CONTRIBUTING.md`](CONTRIBUTING.md)
- สนับสนุนผู้พัฒนาได้ที่ [Ko-fi — xTanTHaix](https://ko-fi.com/xtanthaix)
- **License:** เผยแพร่ภายใต้สัญญาอนุญาต **[MIT](LICENSE)** (ตรงกันทุก crate ในทั้ง main workspace 5 crates และ `undocy-review` 23 crates)
