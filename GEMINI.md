# Sthirah.in - Project Guidelines & Persistent Memory

This file serves as the persistent memory and authoritative project specification for **Sthirah.in** (INVO STHIRAH FOODS HP LLP). Antigravity automatically loads this memory at the start of every session for this workspace.

---

## 1. Brand & Legal Entity Specifications

- **Legal Entity Name**: INVO STHIRAH FOODS HP LLP
- **Brand Name**: Sthirah
- **Registered Address**: No. 620, Ashok Nagar, Sanniyasigundu, Kitchipalyam, Salem, Tamil Nadu – 636015
- **Phone**: +91 93637 02560
- **Email**: invosthirahfoodshpllp@gmail.com
- **Support Email**: customercare@sthirah.in
- **GSTIN**: 33AAWFN2551K1ZV
- **FSSAI License**: 12426018000042
- **State Code**: 33 - Tamil Nadu

---

## 2. Strict Design & Universal Directives

1. **Universal Change Guard**: Enforce strict scoping on all edits ("Dont change anything else"). Modify only target elements requested by the user.
2. **Base Typography**: Lock site-wide root font scaling (`html { font-size: 24px !important; }`, `body { font-size: 24px !important; }`) and prevent font size shrinking when using admin action buttons or navigating tabs.
3. **Header Alignment & Styling**:
   - Header items (Logo, Home, Shop, My Account, Cart) must align in a **perfect straight horizontal center line**.
   - Nav link hover effect: Clean text color change (`color: var(--green-accent) !important; font-weight: 600;`), with no vertical translation/motion friction.
   - Cart badge shape: **Perfect round circle** (`width: 22px; height: 22px; border-radius: 50%; display: inline-flex; align-items: center; justify-content: center;`).
4. **About Us Page Layout**:
   - Single content outer container (`max-width: 900px`, `background: var(--bg-sage)`).
   - Inner company contact box at the bottom must feature a **thick green border** (`border: 3px solid var(--green-accent)`).
5. **Footer Rules**:
   - Reduced vertical menu link spacing (`margin-bottom: 3px; line-height: 1.35;`).
   - Bottom text: `™ 2025-2026 Sthirah | Website Developed by ubittechnologiez.com | Admin Login` (No copyright `©` logo).

---

## 3. GST Tax Invoice & Rounding Mechanics

1. **GST Calculation Rules**:
   - Delivery to **Tamil Nadu**: 2.5% CGST + 2.5% SGST (5% Total GST).
   - Delivery to **Other States**: 5% IGST.
   - **GST State Code Mapping**: Automatic 2-digit Indian State Code lookup embedded for all 36 Indian States & UTs (e.g., `27-Maharashtra`, `33-Tamil Nadu`, `29-Karnataka`, `07-Delhi`, `19-West Bengal`). Displayed under Customer Details (`Bill To`) on every invoice.
2. **Ceiling Round Off**:
   - Total amount is calculated using `Math.ceil(rawTotal)`. Any fractional amount between `.01` and `.99` rounds UP to the next integer.
3. **GST Tax Invoice Layout (`#printable-invoice-area`)**:
   - Header banner: Single centered `Tax Invoice` title.
   - Standard Base Font: All invoice details and table text standardized to `10px` font size. Table cell content vertically aligned in the middle of borders (`vertical-align: middle;`).
   - +2 Font Size & Bold (`12px` bold): Exclusively applied to Company Name (`INVO STHIRAH FOODS HP LLP`), Customer Name (`Bill To`), and Amounts block `Total` row (Label & Amount).
   - Address 4-Line Standard: Both seller and customer addresses formatted into 4 distinct lines (Line 1: Door No. & Street, Line 2: Area, Line 3: Landmark, Line 4: City, State & Pincode).
   - Unbold Elements: Customer phone number, Header meta content (`SIN/2026-2027/002`, `13/08/2026`, `Sthirah.in`), line item quantity (`4 KG`), line item total row (`Total`, `4`, `amount`), and amounts summary rows (`Sub Total`, `Shipping`, `Round off`) rendered in normal `400` font weight.
   - Quantity Total: Total row quantity column shows numerical total only (e.g. `4`, removing `KG`).
   - Line items table: Headers and contents for `#`, `HSN/ SAC`, `MRP`, `Quantity`, `Price/ Unit`, `GST`, and `Final Rate` are centered (`text-align: center;`). `Item name` is left-aligned (`text-align: left;`). `Amount` column and values are right-aligned (`text-align: right;`). GST column shows GST amount total (`₹ 27.14`) without percentage string. Total row features separate top and bottom border lines (`border-top: 1.5px solid #000; border-bottom: 1.5px solid #000`).
   - Amounts block: `Sub Total`, `Shipping`, `Round off`, and `Total` (No previous balance or current balance rows).
   - 100% Print & PDF Match: Live Preview Modal, Print Window, and Save to PDF render identical 1:1 layouts.
   - 2-Column Footer: Left column contains exact Terms & Conditions; Right column contains Authorized Signatory.

---

## 4. Navigation Routing & Browser History

- **URL Hash Hyperlink Slugs**:
  - `#home` -> Home view
  - `#shop` -> All Products catalog (`Our Products Catalog`)
  - `#jaggery-powder` -> Jaggery Powder single product detail view (`openProductDetailView(0)`)
  - `#cart` -> Shopping Cart view
  - `#account` -> My Account view
  - `#address` -> Address Management view
  - `#track-order` -> Order Tracking view
  - `#history` -> Order History view
  - `#privacy-policy` -> Privacy Policy view
  - `#terms` -> Terms & Conditions view
  - `#shipping-policy` -> Shipping Policy view
  - `#refund-policy` -> Cancellation & Return Policy view
  - `#about-us` -> About Us view
  - `#partner` -> Partner With Us view
  - `#admin` -> Admin Console view
- **Browser History Integration**: `pushState`, `popstate`, `hashchange`, and `DOMContentLoaded` listeners enable seamless Back (`<-`) and Forward (`->`) browser navigation.

---

## 5. Database & Security Specifications

1. **Repository Database Master (`./data/db.json`)**:
   - Contains `orders`, `customers`, `reviews`, `activityLogs`, and `company` metadata.
   - Synchronized on load via `GitHubDatabaseManager.init()`.
2. **Security Infrastructure**:
   - Cryptographic HMAC signature verification (`hmacVerified`) for Razorpay payment transactions.
   - Firebase Authentication for customer sign-ins and session security.
   - Role-Based Access Control (RBAC) protecting Admin Console auditing, P&L reports, GSTR-1 tax data, and customer directory details.

---

## 6. Global Allow Rules (Persistent Execution & Permissions)

1. **Autonomous Tool & Command Execution**:
   - **Terminal Commands**: Automatically proceed with non-destructive development, testing, syntax check, and file inspection commands (`node`, `git`, PowerShell read/copy/hash utilities) within the project workspace without repetitive confirmation prompts.
   - **File Modifications**: Permitted to read, edit, and create code, asset, configuration, and documentation files within `d:\Sthirah.in\Sthirah.in 29-08-2026\` and backup mirror directories (`Okay 2 03-10-2026\`).
   - **Web & Documentation Access**: Permitted to read relevant developer docs, MDN references, and official library documentation via web tools.
2. **Mirror Synchronization Rule**:
   - Any modifications made to `index.html` or workspace assets must be mirrored and verified with SHA-256 integrity into `Okay 2 03-10-2026/` automatically.
3. **Safety & Protection Guardrails**:
   - Strictly respect the **Universal Change Guard** ("Dont change anything else"). Never perform extraneous refactoring or modify untouched functionality.
   - Prohibit deletion or modification of production databases, secrets, or remote production infrastructure without explicit instruction.

