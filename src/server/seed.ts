/**
 * Deterministic synthetic pre-seeding for NyayaVault.
 * Zero mocks: every document version is genuinely encrypted with a unique
 * 256-bit DEK + 96-bit IV + AAD, wrapped under kek-v1, dual-hashed, and signed
 * with the domain-separated Ed25519 INGEST_SEAL key.
 * All audit events are gapless & hash-chained, anchored by 3 signed checkpoints.
 */
import crypto from 'node:crypto';
import { canonicalize, nowUtcIso, sha256Hex } from './canonical.ts';
import { appendAuditEventInTx, createAuditCheckpointInTx } from './audit.ts';
import { withImmediateTransaction, type VaultDb } from './db.ts';
import { hashPassword } from './guards.ts';
import {
  encryptAuxTextWithVersionDek,
  encryptDocumentPayload,
  ensureTenantKeyRing,
  signCanonicalPayload,
} from './kms.ts';
import type { Classification, MimeClass, Role } from './types.ts';

export const DEFAULT_TENANT_ID = 'tenant-ind-01';

// Stable password for pre-seeded synthetic evaluator accounts (runtime-configurable via env).
function getSeedAccountPassword(): string {
  return process.env.NYAYAVAULT_SEED_PASSWORD ?? 'NyayaVault#2026!';
}

interface SeedUser {
  userId: string;
  email: string;
  nameEn: string;
  nameHi: string;
  role: Role;
  badgeNumber: string;
  departmentEn: string;
  departmentHi: string;
  clearanceLevel: number;
}

export const SEED_USERS: SeedUser[] = [
  {
    userId: 'usr-io-01',
    email: 'arjun.deshmukh@nyayavault.gov.in',
    nameEn: 'Insp. Arjun Deshmukh',
    nameHi: 'निरी. अर्जुन देशमुख',
    role: 'IO',
    badgeNumber: 'DL-CYB-4419',
    departmentEn: 'Cyber Crime Investigation Cell',
    departmentHi: 'साइबर अपराध जांच प्रकोष्ठ',
    clearanceLevel: 3,
  },
  {
    userId: 'usr-prosecutor-01',
    email: 'meera.iyer@nyayavault.gov.in',
    nameEn: 'Adv. Meera Iyer',
    nameHi: 'अधि. मीरा अय्यर',
    role: 'PROSECUTOR',
    badgeNumber: 'SPP-DEL-0912',
    departmentEn: 'Special Public Prosecutor Office',
    departmentHi: 'विशेष लोक अभियोजक कार्यालय',
    clearanceLevel: 3,
  },
  {
    userId: 'usr-forensic-01',
    email: 'dr.vikram.nair@nyayavault.gov.in',
    nameEn: 'Dr. Vikram Nair',
    nameHi: 'डॉ. विक्रम नायर',
    role: 'FORENSIC',
    badgeNumber: 'CFSL-IND-2088',
    departmentEn: 'Central Forensic Science Lab',
    departmentHi: 'केंद्रीय फोरेंसिक विज्ञान प्रयोगशाला',
    clearanceLevel: 4,
  },
  {
    userId: 'usr-supervisor-01',
    email: 'acp.kavita.rao@nyayavault.gov.in',
    nameEn: 'ACP Kavita Rao',
    nameHi: 'एसीपी कविता राव',
    role: 'SUPERVISOR',
    badgeNumber: 'IPS-MH-1104',
    departmentEn: 'Supervisory Oversight Directorate',
    departmentHi: 'पर्यवेक्षी निगरानी निदेशालय',
    clearanceLevel: 4,
  },
  {
    userId: 'usr-auditor-01',
    email: 'rohit.kulkarni@nyayavault.gov.in',
    nameEn: 'Rohit Kulkarni',
    nameHi: 'रोहित कुलकर्णी',
    role: 'AUDITOR',
    badgeNumber: 'CAG-EVD-0341',
    departmentEn: 'Independent Forensic Audit Wing',
    departmentHi: 'स्वतंत्र फोरेंसिक ऑडिट विंग',
    clearanceLevel: 3,
  },
  {
    userId: 'usr-admin-01',
    email: 'sanjay.verma@nyayavault.gov.in',
    nameEn: 'Sanjay Verma',
    nameHi: 'संजय वर्मा',
    role: 'ADMIN',
    badgeNumber: 'SYS-ADM-0007',
    departmentEn: 'Vault Key & Platform Operations',
    departmentHi: 'वॉल्ट कुंजी एवं प्लेटफ़ॉर्म संचालन',
    clearanceLevel: 1,
  },
];

interface SeedDocSpec {
  docId: string;
  caseId: string;
  titleEn: string;
  titleHi: string;
  docType: string;
  mimeClass: MimeClass;
  classification: Classification;
  evidenceTag: string;
  sourceDevice: string;
  retentionRuleId: string;
  versions: Array<{
    versionId: string;
    versionNo: number;
    filename: string;
    mimeType: string;
    rawBody: string;
    sanitizedBody: string;
    strippedMeta: Record<string, unknown>;
    ocrText: string;
    ocrConfidence: number;
    createdBy: string;
  }>;
}

const SEED_DOCS: SeedDocSpec[] = [
  {
    docId: 'doc-dl-001',
    caseId: 'case-dl-0419',
    titleEn: 'First Information Report & Seizure Memo',
    titleHi: 'प्रथम सूचना रिपोर्ट एवं जब्ती ज्ञापन',
    docType: 'FIR_MEMO',
    mimeClass: 'TEXT',
    classification: 'CONFIDENTIAL',
    evidenceTag: 'EVD-DL-0419-A1',
    sourceDevice: 'CCTNS Terminal #04, Lodhi Road PS',
    retentionRuleId: 'rule-bnss-193',
    versions: [
      {
        versionId: 'ver-dl-001-v1',
        versionNo: 1,
        filename: 'FIR_0419_2026_seizure_v1.txt',
        mimeType: 'text/plain',
        rawBody:
          'NYAYAVAULT RAW INTAKE\nEXIF-GPS: 28.5916N,77.2273E\nAuthor: CCTNS-Export\nFIR: FIR-2026-DL-0419\nSections: BNS 318(4), IT Act 66D\nInitial seizure of 2 hardware wallets and 1 laptop from Connaught Place.',
        sanitizedBody:
          'FIR: FIR-2026-DL-0419\nSections: BNS 318(4), IT Act 66D\nInitial seizure of 2 hardware wallets and 1 laptop from Connaught Place.\nWitnesses: Two independent panchas present under BNSS Section 105.',
        strippedMeta: { removedHeaders: ['EXIF-GPS', 'Author'], parser: 'strict-text-v1' },
        ocrText: 'FIR-2026-DL-0419 registered under BNS 318(4) & IT Act 66D. Seizure memo executed under BNSS Sec 105.',
        ocrConfidence: 0.96,
        createdBy: 'usr-io-01',
      },
      {
        versionId: 'ver-dl-001-v2',
        versionNo: 2,
        filename: 'FIR_0419_2026_seizure_v2.txt',
        mimeType: 'text/plain',
        rawBody:
          'Producer: Scanner-FW-4.1\nFIR: FIR-2026-DL-0419 (Addendum v2)\nSections: BNS 318(4), IT Act 66D, PMLA 3\nAdded bank freeze order references for 14 mule accounts across NCR.',
        sanitizedBody:
          'FIR: FIR-2026-DL-0419 (Addendum v2)\nSections: BNS 318(4), IT Act 66D, PMLA 3\nAdded bank freeze order references for 14 mule accounts across NCR.',
        strippedMeta: { removedHeaders: ['Producer'], parser: 'strict-text-v1' },
        ocrText: 'Addendum v2 includes freeze orders for 14 mule accounts totaling INR 4.82 Crore.',
        ocrConfidence: 0.94,
        createdBy: 'usr-io-01',
      },
    ],
  },
  {
    docId: 'doc-dl-002',
    caseId: 'case-dl-0419',
    titleEn: 'UPI Transaction Trail & Mule Graph',
    titleHi: 'यूपीआई लेनदेन विवरण एवं खाता ग्राफ',
    docType: 'FINANCIAL_LEDGER',
    mimeClass: 'JSON',
    classification: 'RESTRICTED',
    evidenceTag: 'EVD-DL-0419-B2',
    sourceDevice: 'NPCI Forensic Export Bridge',
    retentionRuleId: 'rule-bsa-63',
    versions: [
      {
        versionId: 'ver-dl-002-v1',
        versionNo: 1,
        filename: 'upi_mule_trail_0419.json',
        mimeType: 'application/json',
        rawBody: JSON.stringify(
          {
            __meta: { exportedBy: 'internal-bridge-debug', ip: '10.4.2.19' },
            caseNumber: 'FIR-2026-DL-0419',
            totalAmountInr: 48215000,
            hops: 6,
            flaggedAccounts: 14,
            statutoryCertificate: 'BSA 2023 Section 63(4)',
          },
          null,
          2,
        ),
        sanitizedBody: canonicalize({
          caseNumber: 'FIR-2026-DL-0419',
          flaggedAccounts: 14,
          hops: 6,
          statutoryCertificate: 'BSA 2023 Section 63(4)',
          totalAmountInr: 48215000,
        }),
        strippedMeta: { removedKeys: ['__meta'], parser: 'strict-json-v1' },
        ocrText: 'NPCI trail spans 6 layering hops across 14 flagged UPI handles; total INR 4,82,15,000.',
        ocrConfidence: 0.99,
        createdBy: 'usr-forensic-01',
      },
    ],
  },
  {
    docId: 'doc-dl-003',
    caseId: 'case-dl-0419',
    titleEn: 'Section 63 BSA Hash Certificate',
    titleHi: 'धारा 63 बीएसए हैश प्रमाणपत्र',
    docType: 'BSA_CERT',
    mimeClass: 'TEXT',
    classification: 'RESTRICTED',
    evidenceTag: 'EVD-DL-0419-C1',
    sourceDevice: 'CFSL Signing Workstation',
    retentionRuleId: 'rule-bsa-63',
    versions: [
      {
        versionId: 'ver-dl-003-v1',
        versionNo: 1,
        filename: 'bsa_sec63_cert_dl0419.txt',
        mimeType: 'text/plain',
        rawBody:
          'XMP-Tool: OfficeExport\nCERTIFICATE UNDER SECTION 63(4) BSA 2023\nCertified that electronic records extracted from Exhibit W-01 were acquired using write-blocked imaging.',
        sanitizedBody:
          'CERTIFICATE UNDER SECTION 63(4) BSA 2023\nCertified that electronic records extracted from Exhibit W-01 were acquired using write-blocked imaging.',
        strippedMeta: { removedHeaders: ['XMP-Tool'], parser: 'strict-text-v1' },
        ocrText: 'Section 63(4) BSA 2023 electronic evidence certificate executed by Dr. Vikram Nair, CFSL.',
        ocrConfidence: 0.98,
        createdBy: 'usr-forensic-01',
      },
    ],
  },
  {
    docId: 'doc-mh-001',
    caseId: 'case-mh-0182',
    titleEn: 'Forged Digital Contract Forensic Diff',
    titleHi: 'जाली डिजिटल अनुबंध फोरेंसिक अंतर रिपोर्ट',
    docType: 'FORENSIC_REPORT',
    mimeClass: 'TEXT',
    classification: 'CONFIDENTIAL',
    evidenceTag: 'EVD-MH-0182-A1',
    sourceDevice: 'CFSL Mumbai Document Lab',
    retentionRuleId: 'rule-bsa-63',
    versions: [
      {
        versionId: 'ver-mh-001-v1',
        versionNo: 1,
        filename: 'contract_diff_mh0182_v1.txt',
        mimeType: 'text/plain',
        rawBody:
          'Creator: PyPDF-Forge\nEXHIBIT MH-0182-A1\nIncremental PDF revision altered Clause 9 indemnity cap from INR 50 Lakh to INR 50 Crore post-signing.',
        sanitizedBody:
          'EXHIBIT MH-0182-A1\nIncremental PDF revision altered Clause 9 indemnity cap from INR 50 Lakh to INR 50 Crore post-signing.',
        strippedMeta: { removedHeaders: ['Creator'], parser: 'strict-text-v1' },
        ocrText: 'Post-signature incremental byte append detected on page 14, Clause 9 indemnity amount.',
        ocrConfidence: 0.92,
        createdBy: 'usr-forensic-01',
      },
      {
        versionId: 'ver-mh-001-v2',
        versionNo: 2,
        filename: 'contract_diff_mh0182_v2.txt',
        mimeType: 'text/plain',
        rawBody:
          'Producer: LabTool-v2\nEXHIBIT MH-0182-A1 (Peer Reviewed)\nConfirmed DSC timestamp skew of +11 days 4 hours against CCA root CRL.',
        sanitizedBody:
          'EXHIBIT MH-0182-A1 (Peer Reviewed)\nConfirmed DSC timestamp skew of +11 days 4 hours against CCA root CRL.',
        strippedMeta: { removedHeaders: ['Producer'], parser: 'strict-text-v1' },
        ocrText: 'Peer review validates +11d 4h DSC timestamp skew contradicting signatory hardware token logs.',
        ocrConfidence: 0.95,
        createdBy: 'usr-forensic-01',
      },
    ],
  },
  {
    docId: 'doc-mh-002',
    caseId: 'case-mh-0182',
    titleEn: 'Draft Chargesheet & Witness Matrix',
    titleHi: 'आरोपपत्र मसौदा एवं गवाह सूची',
    docType: 'CHARGESHEET',
    mimeClass: 'TEXT',
    classification: 'RESTRICTED',
    evidenceTag: 'EVD-MH-0182-B1',
    sourceDevice: 'SPP Drafting Terminal',
    retentionRuleId: 'rule-bnss-193',
    versions: [
      {
        versionId: 'ver-mh-002-v1',
        versionNo: 1,
        filename: 'chargesheet_mh0182_draft.txt',
        mimeType: 'text/plain',
        rawBody:
          'Author: DraftUser\nFINAL REPORT UNDER BNSS SECTION 193\nCase: FIR-2026-MH-0182\nWitnesses redacted per DPDP Act 2023 minimization.',
        sanitizedBody:
          'FINAL REPORT UNDER BNSS SECTION 193\nCase: FIR-2026-MH-0182\nWitnesses redacted per DPDP Act 2023 minimization.',
        strippedMeta: { removedHeaders: ['Author'], parser: 'strict-text-v1' },
        ocrText: 'BNSS Sec 193 draft report lists 8 protected witnesses and 4 digital exhibits.',
        ocrConfidence: 0.91,
        createdBy: 'usr-prosecutor-01',
      },
    ],
  },
  {
    docId: 'doc-ka-001',
    caseId: 'case-ka-0077',
    titleEn: 'SCADA Firewall PCAP Summary',
    titleHi: 'स्काडा फ़ायरवॉल पैकेट विश्लेषण सारांश',
    docType: 'NETWORK_LOG',
    mimeClass: 'JSON',
    classification: 'SECRET',
    evidenceTag: 'EVD-KA-0077-S1',
    sourceDevice: 'CERT-In Airgapped Collector',
    retentionRuleId: 'rule-dpdp-08',
    versions: [
      {
        versionId: 'ver-ka-001-v1',
        versionNo: 1,
        filename: 'scada_beacon_ka0077.json',
        mimeType: 'application/json',
        rawBody: JSON.stringify(
          {
            __debugHost: 'sensor-blr-09.local',
            caseNumber: 'FIR-2026-KA-0077',
            c2Indicators: ['198.51.100.44', '203.0.113.18'],
            protocolAnomaly: 'Modbus/TCP unauthorized write coil 0x05',
            severity: 'CRITICAL',
          },
          null,
          2,
        ),
        sanitizedBody: canonicalize({
          c2Indicators: ['198.51.100.44', '203.0.113.18'],
          caseNumber: 'FIR-2026-KA-0077',
          protocolAnomaly: 'Modbus/TCP unauthorized write coil 0x05',
          severity: 'CRITICAL',
        }),
        strippedMeta: { removedKeys: ['__debugHost'], parser: 'strict-json-v1' },
        ocrText: 'Unauthorized Modbus/TCP coil write attempts traced to two external relay endpoints.',
        ocrConfidence: 0.97,
        createdBy: 'usr-forensic-01',
      },
    ],
  },
  {
    docId: 'doc-ka-002',
    caseId: 'case-ka-0077',
    titleEn: 'Volatile RAM Dump Artifact Notes',
    titleHi: 'रैम डंप फोरेंसिक अवलोकन नोट्स',
    docType: 'FORENSIC_REPORT',
    mimeClass: 'TEXT',
    classification: 'SECRET',
    evidenceTag: 'EVD-KA-0077-S2',
    sourceDevice: 'CFSL Bengaluru Incident Van',
    retentionRuleId: 'rule-bsa-63',
    versions: [
      {
        versionId: 'ver-ka-002-v1',
        versionNo: 1,
        filename: 'ram_analysis_ka0077_v1.txt',
        mimeType: 'text/plain',
        rawBody:
          'Operator-Note: temp\nVOLATILE MEMORY TRIAGE\nIdentified fileless loader injected into telemetry daemon PID 4812.',
        sanitizedBody:
          'VOLATILE MEMORY TRIAGE\nIdentified fileless loader injected into telemetry daemon PID 4812.',
        strippedMeta: { removedHeaders: ['Operator-Note'], parser: 'strict-text-v1' },
        ocrText: 'Fileless memory-resident loader detected inside PID 4812; hashes extracted for court exhibit.',
        ocrConfidence: 0.93,
        createdBy: 'usr-forensic-01',
      },
      {
        versionId: 'ver-ka-002-v2',
        versionNo: 2,
        filename: 'ram_analysis_ka0077_v2.txt',
        mimeType: 'text/plain',
        rawBody:
          'Operator-Note: temp2\nVOLATILE MEMORY TRIAGE (Corroborated)\nCross-matched shellcode mutex with prior infrastructure intrusion report.',
        sanitizedBody:
          'VOLATILE MEMORY TRIAGE (Corroborated)\nCross-matched shellcode mutex with prior infrastructure intrusion report.',
        strippedMeta: { removedHeaders: ['Operator-Note'], parser: 'strict-text-v1' },
        ocrText: 'Corroborated mutex attribution across two independent telemetry relays.',
        ocrConfidence: 0.95,
        createdBy: 'usr-forensic-01',
      },
    ],
  },
];

export function seedDatabaseIfEmpty(db: VaultDb): { seeded: boolean } {
  const existing = db.prepare('SELECT COUNT(*) as cnt FROM TENANTS').get() as { cnt: number };
  if (existing.cnt > 0) {
    ensureTenantKeyRing(db, DEFAULT_TENANT_ID);
    return { seeded: false };
  }

  const baseTime = Date.parse('2026-11-10T06:00:00.000Z');
  const ts = (offsetMinutes: number) => new Date(baseTime + offsetMinutes * 60_000).toISOString();
  const futureDate = (daysAhead: number) => new Date(Date.now() + daysAhead * 86_400_000).toISOString();
  const pastDate = (daysAgo: number) => new Date(Date.now() - daysAgo * 86_400_000).toISOString();

  withImmediateTransaction(db, () => {
    // 1. Tenant
    db.prepare(
      `INSERT INTO TENANTS (tenant_id, name_en, name_hi, jurisdiction, created_at_utc)
       VALUES (?, ?, ?, ?, ?)`,
    ).run(
      DEFAULT_TENANT_ID,
      'National Digital Forensics Registry',
      'राष्ट्रीय डिजिटल फोरेंसिक रजिस्ट्री',
      'India (BNSS 2023 / BSA 2023 / IT Act 2000 / DPDP Act 2023)',
      ts(0),
    );

    // 2. KMS key ring (KEK + 3 strictly domain-separated Ed25519 keys)
    ensureTenantKeyRing(db, DEFAULT_TENANT_ID);

    // 3. Users (6 roles)
    const passwordHash = hashPassword(getSeedAccountPassword());
    for (const u of SEED_USERS) {
      db.prepare(
        `INSERT INTO USERS (user_id, tenant_id, email, name_en, name_hi, role, badge_number, department_en, department_hi, clearance_level, password_hash, status, created_at_utc)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?)`,
      ).run(
        u.userId,
        DEFAULT_TENANT_ID,
        u.email,
        u.nameEn,
        u.nameHi,
        u.role,
        u.badgeNumber,
        u.departmentEn,
        u.departmentHi,
        u.clearanceLevel,
        passwordHash,
        ts(1),
      );
    }

    // 4. Retention Rules
    const rules = [
      {
        ruleId: 'rule-bnss-193',
        nameEn: 'BNSS Section 193 Trial Retention',
        nameHi: 'बीएनएसएस धारा 193 परीक्षण संरक्षण',
        statuteRef: 'BNSS 2023 §193 / §105',
        days: 3650,
      },
      {
        ruleId: 'rule-bsa-63',
        nameEn: 'BSA Section 63 Electronic Seal Lock',
        nameHi: 'बीएसए धारा 63 इलेक्ट्रॉनिक सील लॉक',
        statuteRef: 'BSA 2023 §63(4)',
        days: 5475,
      },
      {
        ruleId: 'rule-dpdp-08',
        nameEn: 'DPDP Purpose-Limited Forensic Hold',
        nameHi: 'डीपीडीपी उद्देश्य-सीमित फोरेंसिक होल्ड',
        statuteRef: 'DPDP Act 2023 §8 & §17',
        days: 1825,
      },
    ];
    for (const r of rules) {
      db.prepare(
        `INSERT INTO RETENTION_RULES (rule_id, tenant_id, name_en, name_hi, statute_ref, min_retention_days, worm_lock_required, legal_hold_override, created_at_utc)
         VALUES (?, ?, ?, ?, ?, ?, 1, 1, ?)`,
      ).run(r.ruleId, DEFAULT_TENANT_ID, r.nameEn, r.nameHi, r.statuteRef, r.days, ts(2));
    }

    // 5. Three Indian Cases
    const cases = [
      {
        caseId: 'case-dl-0419',
        caseNumber: 'FIR-2026-DL-0419',
        titleEn: 'NCR Multi-Hop UPI Syndicated Fraud',
        titleHi: 'एनसीआर मल्टी-हॉप यूपीआई संगठित धोखाधड़ी',
        summaryEn: 'Coordinated cyber-enabled mule account laundering spanning 14 bank nodes and hardware wallets.',
        summaryHi: '14 बैंक खातों और हार्डवेयर वॉलेट के माध्यम से संगठित साइबर वित्तीय धोखाधड़ी।',
        courtStation: 'Special Court (Patiala House), New Delhi',
        statutes: ['BNS 318(4)', 'IT Act 66D', 'BNSS 105', 'BSA 63(4)'],
        classification: 'RESTRICTED',
        retentionRuleId: 'rule-bnss-193',
        status: 'UNDER_INVESTIGATION',
        leadIoId: 'usr-io-01',
      },
      {
        caseId: 'case-mh-0182',
        caseNumber: 'FIR-2026-MH-0182',
        titleEn: 'Post-Signature Digital Contract Forgery',
        titleHi: 'हस्ताक्षर उपरांत डिजिटल अनुबंध जालसाजी',
        summaryEn: 'Incremental PDF manipulation and backdated DSC timestamping altering commercial indemnity clauses.',
        summaryHi: 'अनुबंध शर्तों में हेरफेर हेतु पीडीएफ संशोधन और डीएससी टाइमस्टैम्प में छेड़छाड़।',
        courtStation: 'Sessions Court (Fort), Mumbai',
        statutes: ['BNS 336', 'IT Act 65', 'BSA 63(4)', 'BNSS 193'],
        classification: 'CONFIDENTIAL',
        retentionRuleId: 'rule-bsa-63',
        status: 'TRIAL',
        leadIoId: 'usr-io-01',
      },
      {
        caseId: 'case-ka-0077',
        caseNumber: 'FIR-2026-KA-0077',
        titleEn: 'Power Grid SCADA Intrusion Inquiry',
        titleHi: 'पावर ग्रिड स्काडा घुसपैठ जांच',
        summaryEn: 'Unauthorized Modbus/TCP control commands and volatile memory loader recovered from regional substation.',
        summaryHi: 'क्षेत्रीय सबस्टेशन में अनधिकृत मोडबस कमांड और मेमोरी-निवासी लोडर की बरामदगी।',
        courtStation: 'Special Cyber Court, Bengaluru',
        statutes: ['IT Act 70', 'IT Act 66F', 'DPDP Act 17', 'BSA 63(4)'],
        classification: 'SECRET',
        retentionRuleId: 'rule-dpdp-08',
        status: 'OPEN',
        leadIoId: 'usr-io-01',
      },
    ];

    for (const c of cases) {
      db.prepare(
        `INSERT INTO CASES (
          case_id, tenant_id, case_number, title_en, title_hi, summary_en, summary_hi,
          court_station, statutes_json, classification, legal_hold, retention_rule_id, status, lead_io_id, created_at_utc
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)`,
      ).run(
        c.caseId,
        DEFAULT_TENANT_ID,
        c.caseNumber,
        c.titleEn,
        c.titleHi,
        c.summaryEn,
        c.summaryHi,
        c.courtStation,
        canonicalize(c.statutes),
        c.classification,
        c.retentionRuleId,
        c.status,
        c.leadIoId,
        ts(5),
      );
    }

    // 6. Case Assignments (deliberately excludes IO from case-ka-0077 & includes an EXPIRED Prosecutor assignment on case-ka-0077 for red-team tests!)
    const assignments = [
      // case-dl-0419
      { id: 'asgn-01', userId: 'usr-io-01', caseId: 'case-dl-0419', role: 'IO', expires: futureDate(180) },
      { id: 'asgn-02', userId: 'usr-prosecutor-01', caseId: 'case-dl-0419', role: 'PROSECUTOR', expires: futureDate(180) },
      { id: 'asgn-03', userId: 'usr-forensic-01', caseId: 'case-dl-0419', role: 'FORENSIC', expires: futureDate(180) },
      { id: 'asgn-04', userId: 'usr-supervisor-01', caseId: 'case-dl-0419', role: 'SUPERVISOR', expires: futureDate(365) },
      { id: 'asgn-05', userId: 'usr-auditor-01', caseId: 'case-dl-0419', role: 'AUDITOR', expires: futureDate(365) },
      // case-mh-0182
      { id: 'asgn-06', userId: 'usr-io-01', caseId: 'case-mh-0182', role: 'IO', expires: futureDate(120) },
      { id: 'asgn-07', userId: 'usr-prosecutor-01', caseId: 'case-mh-0182', role: 'PROSECUTOR', expires: futureDate(120) },
      { id: 'asgn-08', userId: 'usr-forensic-01', caseId: 'case-mh-0182', role: 'FORENSIC', expires: futureDate(120) },
      { id: 'asgn-09', userId: 'usr-supervisor-01', caseId: 'case-mh-0182', role: 'SUPERVISOR', expires: futureDate(365) },
      // case-ka-0077 (restricted: IO NOT assigned; Prosecutor assignment EXPIRED)
      { id: 'asgn-10', userId: 'usr-forensic-01', caseId: 'case-ka-0077', role: 'FORENSIC', expires: futureDate(90) },
      { id: 'asgn-11', userId: 'usr-supervisor-01', caseId: 'case-ka-0077', role: 'SUPERVISOR', expires: futureDate(365) },
      { id: 'asgn-12', userId: 'usr-prosecutor-01', caseId: 'case-ka-0077', role: 'PROSECUTOR', expires: pastDate(10) },
    ];
    for (const a of assignments) {
      db.prepare(
        `INSERT INTO CASE_ASSIGNMENTS (assignment_id, tenant_id, user_id, case_id, assignment_role, granted_by, granted_at_utc, expires_at_utc, revoked_at_utc)
         VALUES (?, ?, ?, ?, ?, 'usr-supervisor-01', ?, ?, NULL)`,
      ).run(a.id, DEFAULT_TENANT_ID, a.userId, a.caseId, a.role, ts(8), a.expires);
    }

    // 7. Documents & 10 genuinely encrypted + Ed25519-sealed DOC_VERSIONS
    let auditOffset = 15;
    let versionCount = 0;

    appendAuditEventInTx(db, {
      tenantId: DEFAULT_TENANT_ID,
      actorId: 'usr-admin-01',
      actorRole: 'ADMIN',
      action: 'TENANT_KEYRING_INITIALIZED',
      targetType: 'KEY_RING',
      targetId: 'kek-v1',
      outcome: 'INFO',
      reasonCode: 'DOMAIN_SEPARATED_KEYS_ACTIVE',
      payload: {
        kekId: 'kek-v1',
        signingKids: ['sig-ingest-v1', 'sig-checkpoint-v1', 'sig-manifest-v1'],
      },
      createdAtUtc: ts(10),
    });

    for (const spec of SEED_DOCS) {
      const wormUntil = futureDate(3650);
      db.prepare(
        `INSERT INTO DOCUMENTS (
          doc_id, tenant_id, case_id, title_en, title_hi, doc_type, mime_class,
          classification, legal_hold, worm_locked_until_utc, retention_rule_id,
          evidence_tag, source_device, created_by, current_version_id, created_at_utc
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, NULL, ?)`,
      ).run(
        spec.docId,
        DEFAULT_TENANT_ID,
        spec.caseId,
        spec.titleEn,
        spec.titleHi,
        spec.docType,
        spec.mimeClass,
        spec.classification,
        wormUntil,
        spec.retentionRuleId,
        spec.evidenceTag,
        spec.sourceDevice,
        spec.versions[0].createdBy,
        ts(auditOffset),
      );

      let latestVersionId = '';
      for (const v of spec.versions) {
        const rawBytes = Buffer.from(v.rawBody, 'utf8');
        const sanitizedBytes = Buffer.from(v.sanitizedBody, 'utf8');
        const rawSha256 = sha256Hex(rawBytes);
        const sanitizedSha256 = sha256Hex(sanitizedBytes);

        const env = encryptDocumentPayload(db, {
          tenantId: DEFAULT_TENANT_ID,
          caseId: spec.caseId,
          docId: spec.docId,
          versionId: v.versionId,
          mimeClass: spec.mimeClass,
          plaintext: sanitizedBytes,
        });

        const ocrEnc = encryptAuxTextWithVersionDek(db, {
          tenantId: DEFAULT_TENANT_ID,
          docId: spec.docId,
          versionId: v.versionId,
          dekKekId: env.dekKekId,
          wrappedDekB64: env.wrappedDekB64,
          dekWrapIvB64: env.dekWrapIvB64,
          dekWrapTagB64: env.dekWrapTagB64,
          text: v.ocrText,
        });

        const sealedAt = ts(auditOffset);
        const seal = signCanonicalPayload(db, {
          tenantId: DEFAULT_TENANT_ID,
          domain: 'INGEST_SEAL',
          payload: {
            aad: env.aadString,
            case_id: spec.caseId,
            doc_id: spec.docId,
            kek_id: env.dekKekId,
            mime_class: spec.mimeClass,
            raw_sha256: rawSha256,
            sanitized_sha256: sanitizedSha256,
            sealed_at_utc: sealedAt,
            tenant_id: DEFAULT_TENANT_ID,
            version_id: v.versionId,
          },
          refType: 'DOC_VERSION',
          refId: v.versionId,
          signedAtUtc: sealedAt,
        });

        db.prepare(
          `INSERT INTO DOC_VERSIONS (
            version_id, doc_id, tenant_id, case_id, version_no, original_filename,
            mime_type, mime_class, size_bytes, raw_sha256, sanitized_sha256,
            sanitized_meta_json, ciphertext_b64, iv_b64, auth_tag_b64,
            wrapped_dek_b64, dek_wrap_iv_b64, dek_wrap_tag_b64, dek_kek_id,
            aad_string, ocr_text_ciphertext_b64, ocr_iv_b64, ocr_tag_b64,
            ocr_confidence, ocr_confirmed_by, ocr_confirmed_at_utc,
            ingest_seal_sig_id, created_by, created_at_utc
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        ).run(
          v.versionId,
          spec.docId,
          DEFAULT_TENANT_ID,
          spec.caseId,
          v.versionNo,
          v.filename,
          v.mimeType,
          spec.mimeClass,
          sanitizedBytes.length,
          rawSha256,
          sanitizedSha256,
          canonicalize(v.strippedMeta),
          env.ciphertextB64,
          env.ivB64,
          env.authTagB64,
          env.wrappedDekB64,
          env.dekWrapIvB64,
          env.dekWrapTagB64,
          env.dekKekId,
          env.aadString,
          ocrEnc.ocrCiphertextB64,
          ocrEnc.ocrIvB64,
          ocrEnc.ocrTagB64,
          v.ocrConfidence,
          v.createdBy,
          sealedAt,
          seal.sigId,
          v.createdBy,
          sealedAt,
        );

        latestVersionId = v.versionId;
        versionCount++;

        appendAuditEventInTx(db, {
          tenantId: DEFAULT_TENANT_ID,
          caseId: spec.caseId,
          actorId: v.createdBy,
          actorRole: v.createdBy === 'usr-forensic-01' ? 'FORENSIC' : v.createdBy === 'usr-prosecutor-01' ? 'PROSECUTOR' : 'IO',
          action: 'DOCUMENT_INGEST_SEALED',
          targetType: 'DOC_VERSION',
          targetId: v.versionId,
          outcome: 'ALLOW',
          reasonCode: 'DUAL_HASH_AND_ED25519_SEAL_VERIFIED',
          payload: {
            docId: spec.docId,
            versionNo: v.versionNo,
            rawSha256,
            sanitizedSha256,
            kekId: env.dekKekId,
            ingestSealSigId: seal.sigId,
          },
          createdAtUtc: sealedAt,
        });

        // Create checkpoints after event 5 and event 10
        if (versionCount === 4) {
          createAuditCheckpointInTx(db, DEFAULT_TENANT_ID, ts(auditOffset + 1));
        } else if (versionCount === 8) {
          createAuditCheckpointInTx(db, DEFAULT_TENANT_ID, ts(auditOffset + 1));
        }
        auditOffset += 4;
      }

      db.prepare('UPDATE DOCUMENTS SET current_version_id = ? WHERE doc_id = ?').run(latestVersionId, spec.docId);
    }

    // 8. Additional realistic chained governance/security audit events (total > 15)
    const extraEvents = [
      {
        caseId: 'case-dl-0419',
        actorId: 'usr-prosecutor-01',
        actorRole: 'PROSECUTOR' as Role,
        action: 'DOCUMENT_WATERMARKED_PREVIEW',
        targetType: 'DOC_VERSION',
        targetId: 'ver-dl-002-v1',
        outcome: 'ALLOW' as const,
        reasonCode: 'ALLOW_ALL_GATES',
        payload: { purpose: 'Chargesheet evidentiary review under BNSS 193' },
      },
      {
        caseId: 'case-ka-0077',
        actorId: 'usr-io-01',
        actorRole: 'IO' as Role,
        action: 'ABAC_POLICY_EVALUATION',
        targetType: 'DOC_VERSION',
        targetId: 'ver-ka-001-v1',
        outcome: 'DENY' as const,
        reasonCode: 'CROSS_CASE_READ_DENY',
        payload: { attemptedAction: 'READ_PAYLOAD', reason: 'Unassigned to FIR-2026-KA-0077' },
      },
      {
        caseId: 'case-dl-0419',
        actorId: 'usr-admin-01',
        actorRole: 'ADMIN' as Role,
        action: 'PAYLOAD_DECRYPT_ATTEMPT',
        targetType: 'DOC_VERSION',
        targetId: 'ver-dl-001-v2',
        outcome: 'DENY' as const,
        reasonCode: 'ADMIN_DECRYPT_FORBIDDEN',
        payload: { enforcedInvariant: 'SEPARATION_OF_DUTIES' },
      },
      {
        caseId: 'case-mh-0182',
        actorId: 'usr-forensic-01',
        actorRole: 'FORENSIC' as Role,
        action: 'LEGAL_HOLD_VERIFIED',
        targetType: 'DOCUMENT',
        targetId: 'doc-mh-001',
        outcome: 'INFO' as const,
        reasonCode: 'WORM_RETENTION_ACTIVE',
        payload: { statute: 'BSA 2023 §63(4)' },
      },
    ];

    for (const ev of extraEvents) {
      appendAuditEventInTx(db, {
        tenantId: DEFAULT_TENANT_ID,
        ...ev,
        createdAtUtc: ts(auditOffset),
      });
      auditOffset += 3;
    }

    // 9. Two pending approval requests (1 EXPORT, 1 BREAK_GLASS)
    db.prepare(
      `INSERT INTO ACCESS_REQUESTS (
        request_id, tenant_id, case_id, doc_id, version_id, requester_id,
        request_type, purpose, justification, status, approver_id, decision_reason,
        decided_at_utc, review_status, supervisor_reviewed_by, auditor_reviewed_by,
        lock_version, created_at_utc, expires_at_utc
      ) VALUES (?, ?, ?, ?, ?, ?, 'EXPORT', ?, ?, 'PENDING', NULL, NULL, NULL, 'NOT_REQUIRED', NULL, NULL, 1, ?, ?)`,
    ).run(
      'req-pending-export-01',
      DEFAULT_TENANT_ID,
      'case-dl-0419',
      'doc-dl-002',
      'ver-dl-002-v1',
      'usr-prosecutor-01',
      'Court submission bundle for Patiala House remand hearing',
      'Required for certified filing alongside BSA 63(4) certificate.',
      ts(auditOffset),
      futureDate(14),
    );

    db.prepare(
      `INSERT INTO ACCESS_REQUESTS (
        request_id, tenant_id, case_id, doc_id, version_id, requester_id,
        request_type, purpose, justification, status, approver_id, decision_reason,
        decided_at_utc, review_status, supervisor_reviewed_by, auditor_reviewed_by,
        lock_version, created_at_utc, expires_at_utc
      ) VALUES (?, ?, ?, ?, ?, ?, 'BREAK_GLASS', ?, ?, 'PENDING', NULL, NULL, NULL, 'PENDING_SUPERVISOR_AUDITOR', NULL, NULL, 1, ?, ?)`,
    ).run(
      'req-pending-bg-02',
      DEFAULT_TENANT_ID,
      'case-ka-0077',
      'doc-ka-001',
      'ver-ka-001-v1',
      'usr-io-01',
      'Urgent threat correlation across NCR and Bengaluru substations',
      'Active grid containment requires immediate review of SCADA Modbus IOC payload prior to court recess.',
      ts(auditOffset + 1),
      futureDate(7),
    );

    // Emit audit event for the pending break-glass alert and anchor checkpoint #3
    appendAuditEventInTx(db, {
      tenantId: DEFAULT_TENANT_ID,
      caseId: 'case-ka-0077',
      actorId: 'usr-io-01',
      actorRole: 'IO',
      action: 'BREAK_GLASS_REQUESTED',
      targetType: 'ACCESS_REQUEST',
      targetId: 'req-pending-bg-02',
      outcome: 'ALERT',
      reasonCode: 'MANDATORY_DUAL_REVIEW_FLAGGED',
      payload: { docId: 'doc-ka-001', reviewStatus: 'PENDING_SUPERVISOR_AUDITOR' },
      createdAtUtc: ts(auditOffset + 2),
    });

    createAuditCheckpointInTx(db, DEFAULT_TENANT_ID, ts(auditOffset + 3));
  });

  // Reference check to avoid unused import warning
  void nowUtcIso;
  void crypto;
  return { seeded: true };
}
