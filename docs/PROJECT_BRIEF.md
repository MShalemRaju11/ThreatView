### **Project Overview**

**Case Study: ThreatView**

Small to medium-sized businesses (SMBs) are prime targets for cyberattacks, yet they often cannot afford the six-figure price tags of enterprise Threat Intelligence Platforms (TIPs). They operate in the dark, unaware if their industry is being targeted or if their IPs have been compromised.

"ThreatView" is the solution: an affordable, aggregated dashboard that translates raw data into actionable insights. 

As a **Security Software Engineer Intern**, you will build a system that acts as a central nervous system for threat data. You will ingest noisy data from sources like **AlienVault OTX** and **PhishTank**, normalize it, and present it in a way that allows a non-expert IT manager to say, *"We need to block this IP address immediately."*

---

### **Key Objectives & Technical Architecture**

#### **Phase 1: The Ingestion Engine (ETL)**
*   **Data Aggregation:** You are building a backend service (using **Python** or **Node.js**) that connects to multiple public APIs.
*   **The Scheduler:** Threat data changes every minute. You must implement a scheduler (e.g., **Celery** or **node-cron**) to pull fresh data at regular intervals.
*   **Normalization:** Source A might call it `"src_ip"`, Source B might call it `"origin_address"`. Your system must map these distinct schemas into a single unified `ThreatModel` in your database.

#### **Phase 2: The Intelligence Dashboard**
*   **Visualization:** A wall of text is useless. You need to build a **React** frontend using **Chart.js**, **Recharts**, or **D3.js**.
*   **Key Metrics to Display:**
    *   *Global Threat Map:* Which countries are the top sources of attacks right now?
    *   *Malware Trends:* Is "Ransomware" trending up this week?
    *   *Recent IoCs:* A sortable list of the latest Indicators of Compromise (IPs, Domains, File Hashes).

#### **Phase 3: Alerting & Search**
*   **Searchable IoC Database:** Users should be able to paste a suspicious IP address and see if it appears in any of your feeds.
*   **Custom Alerts:** Implement a logic engine that triggers notifications.
    *   *Logic:* `IF (New_Threat.industry == "Healthcare") AND (User.industry == "Healthcare") THEN Send_Email()`.
    *   *Brand Monitoring:* Alert the user if their domain name appears in a phishing feed.

#### **Phase 4: Reporting & Monetization**
*   **PDF Generation:** Managers need reports for the C-Suite. Use a library like **Puppeteer** or **ReportLab** to generate a "Weekly Threat Landscape" PDF.
*   **Tiered Access (RBAC):**
    *   *Free:* 24-hour data window.
    *   *Pro:* Historical search + API Access + CSV Export.

---

### **Prerequisites**

*   **Languages:** Python (preferred for data handling) or Node.js.
*   **Frontend:** React.js, Data Visualization Libraries.
*   **Database:** PostgreSQL (Relational) or MongoDB (Flexible schema for varied feeds).
*   **Concepts:** REST APIs, ETL (Extract, Transform, Load), Cron Jobs, Basic Cyber Terminology (IoC, Phishing, Malware).

---

### **Deliverables**

**1. The GitHub Repository**
*   **Backend:** Modular code separating the `ingestors` (API logic) from the `api` (Dashboard logic).
*   **Scheduler:** A clear definition of how often jobs run.

**2. The Live Application**
*   Deployed on a cloud provider.
*   **Data Latency:** The dashboard should show data from the current day (proving the scheduler is working).

**3. Threat Feed Documentation**
*   A list of the open-source APIs you integrated (e.g., "integrated AlienVault for IP reputation, PhishTank for URLs").

---

### **Project Timeline & Deadlines**

*   **Week 1: Data Ingestion**
    *   *Goal:* The Pipeline.
    *   *Tasks:* Select 2-3 APIs. Build the ETL scripts. Normalize the data. Store it in the database. Schedule the job to run every hour.

*   **Week 2: Visualization**
    *   *Goal:* The Dashboard.
    *   *Tasks:* Build the API endpoints to serve aggregated stats. Build the React frontend. Create the "Attack Map" and "Trend Charts."

*   **Week 3: Search & Alerts**
    *   *Goal:* Actionable Intel.
    *   *Tasks:* Build the Search Bar (query optimization is key here). Implement the Alerting Logic. Integrate an email service (SendGrid) for notifications.

*   **Week 4: Reporting & Polish**
    *   *Goal:* Value Add.
    *   *Tasks:* Build the PDF Report generator. Implement the Subscription gates (locking historical data). Final QA and Deployment.

## Resource-pack implementation notes
Fixture providers are mock adapters, not actual OTX or PhishTank response schemas. Live providers are optional integrations requiring current provider documentation and credentials. Confidence is source-specific and not a calibrated compromise probability. No automatic blocking based solely on a feed hit.
