/**
 * Complete English / Hindi dictionary for NyayaVault UI.
 */
export type Lang = 'en' | 'hi';

export interface Dict {
  brand: string;
  navDashboard: string;
  navCases: string;
  navApprovals: string;
  navAudit: string;
  navAdmin: string;
  roleSwitcher: string;
  activeSession: string;
  cases: string;
  sealedVersions: string;
  pendingApprovals: string;
  breakGlassAlerts: string;
  auditEvents: string;
  checkpoints: string;
  activeKek: string;
  chainStatus: string;
  chainValid: string;
  chainTampered: string;
  verifyChain: string;
  anchorCheckpoint: string;
  simulateTamper: string;
  restoreTamper: string;
  ingestEvidence: string;
  exportBundle: string;
  previewWatermarked: string;
  requestApproval: string;
  approve: string;
  deny: string;
  rotateKek: string;
  purpose: string;
  justification: string;
  breakGlass: string;
  rawHash: string;
  sanitizedHash: string;
  aadBinding: string;
  ingestSeal: string;
  legalHold: string;
  wormLock: string;
  separationOfDuties: string;
  ocrConfidence: string;
  confirmOcrAndSeal: string;
  runSanitizer: string;
  tryRawDownload: string;
  tryDelete: string;
  backToDashboard: string;
  backToCase: string;
  noRecords: string;
  loading: string;
  dark: string;
  light: string;
  assigned: string;
  unassigned: string;
  expired: string;
  reviewRequired: string;
  reviewed: string;
  publicKeyRegistry: string;
  immutabilityTriggers: string;
  retentionRules: string;
  usersDirectory: string;
  recordReview: string;
  decisionReason: string;
  cancel: string;
  close: string;
  filterAll: string;
  filterAllow: string;
  filterDeny: string;
  filterAlert: string;
  dashboardHeading: string;
  dashboardSub: string;
  approvalsHeading: string;
  approvalsSub: string;
  auditHeading: string;
  auditSub: string;
  adminHeading: string;
  adminSub: string;
  casesHeading: string;
  casesSub: string;
  abacTraceTitle: string;
  watermarkedPreviewTitle: string;
  versionHistory: string;
  caseAssignments: string;
  sealedDocuments: string;
  recentEvents: string;
  governanceAlerts: string;
  devOnlyNotice: string;
  signIn: string;
  registerAccount: string;
  forgotPassword: string;
  resetPassword: string;
  signOut: string;
  emailLabel: string;
  passwordLabel: string;
  fullNameLabel: string;
  departmentLabel: string;
  newPasswordLabel: string;
  resetTokenLabel: string;
  cameraToggle: string;
  cameraCapture: string;
  cameraRetake: string;
  cameraRemove: string;
  cameraStart: string;
  cameraStop: string;
  cameraDenied: string;
  cameraRequiredNotice: string;
  otpHeading: string;
  otpLabel: string;
  otpVerify: string;
  otpResend: string;
  otpSentHint: string;
  otpDevNotice: string;
  navLoginLogs: string;
  tabChainLedger: string;
  tabLoginLogs: string;
  viewSnapshot: string;
  snapshotModalTitle: string;
  evaluatorQuickSwitch: string;
}

export const I18N: Record<Lang, Dict> = {
  en: {
    brand: 'NyayaVault',
    navDashboard: 'Dashboard',
    navCases: 'Cases',
    navApprovals: 'Approvals',
    navAudit: 'Audit Ledger',
    navAdmin: 'Admin & KMS',
    roleSwitcher: 'Active Role',
    activeSession: 'Session',
    cases: 'Active Cases',
    sealedVersions: 'Sealed Versions',
    pendingApprovals: 'Pending Approvals',
    breakGlassAlerts: 'Break-Glass Alerts',
    auditEvents: 'Chained Events',
    checkpoints: 'Signed Checkpoints',
    activeKek: 'Active KEK',
    chainStatus: 'Chain Integrity',
    chainValid: 'Verified Intact',
    chainTampered: 'Integrity Failure',
    verifyChain: 'Verify Chain',
    anchorCheckpoint: 'Anchor Checkpoint',
    simulateTamper: 'Simulate Tamper',
    restoreTamper: 'Restore Row',
    ingestEvidence: 'Ingest Evidence',
    exportBundle: 'Export Court Bundle (.zip)',
    previewWatermarked: 'Watermarked Preview',
    requestApproval: 'Request Approval',
    approve: 'Approve',
    deny: 'Deny',
    rotateKek: 'Rotate KEK',
    purpose: 'Stated Purpose',
    justification: 'Justification',
    breakGlass: 'Break-Glass Emergency',
    rawHash: 'Raw SHA-256',
    sanitizedHash: 'Sanitized SHA-256',
    aadBinding: 'AAD Binding Tuple',
    ingestSeal: 'Ed25519 Ingest Seal',
    legalHold: 'Legal Hold',
    wormLock: 'WORM Lock Until',
    separationOfDuties: 'Separation of Duties',
    ocrConfidence: 'OCR Confidence',
    confirmOcrAndSeal: 'Confirm OCR & Seal Evidence',
    runSanitizer: 'Validate & Sanitize',
    tryRawDownload: 'Test Raw Download Block',
    tryDelete: 'Test Legal Hold Delete',
    backToDashboard: 'Dashboard',
    backToCase: 'Back to Case',
    noRecords: 'No matching records found.',
    loading: 'Loading verified vault state…',
    dark: 'Dark',
    light: 'Light',
    assigned: 'Assigned',
    unassigned: 'Not Assigned',
    expired: 'Expired',
    reviewRequired: 'Dual Review Required',
    reviewed: 'Dual Review Complete',
    publicKeyRegistry: 'KMS Public Key Registry',
    immutabilityTriggers: 'SQLite Immutability Triggers',
    retentionRules: 'Statutory Retention Rules',
    usersDirectory: 'Authorized Officers',
    recordReview: 'Record Dual Review',
    decisionReason: 'Decision Reason',
    cancel: 'Cancel',
    close: 'Close',
    filterAll: 'All',
    filterAllow: 'Allow',
    filterDeny: 'Deny',
    filterAlert: 'Alert',
    dashboardHeading: 'Evidence Command Overview',
    dashboardSub: 'Cryptographically sealed case repository aligned with BNSS 2023, BSA 2023, IT Act 2000, and DPDP Act 2023.',
    approvalsHeading: 'Governance & Approval Queue',
    approvalsSub: 'Optimistic state-machine transitions enforcing non-self approval and mandatory dual review for break-glass events.',
    auditHeading: 'Immutable Audit Ledger & Checkpoints',
    auditSub: 'Serialized SHA-256 event chain anchored by Merkle-rooted Ed25519 checkpoints.',
    adminHeading: 'Key Management & Policy Controls',
    adminSub: 'Versioned KEK rotation with DEK re-wrapping, public verification keys, and database immutability triggers.',
    casesHeading: 'Active Case Dossiers',
    casesSub: 'Statutory assignments, retention rules, and sealed document versions.',
    abacTraceTitle: '4-Gate ABAC Policy Trace',
    watermarkedPreviewTitle: 'Watermarked Server-Side Preview',
    versionHistory: 'Sealed Versions',
    caseAssignments: 'Case Assignments',
    sealedDocuments: 'Sealed Exhibits',
    recentEvents: 'Recent Audit Events',
    governanceAlerts: 'Pending Governance & Alerts',
    devOnlyNotice: 'Dev-only tamper test',
    signIn: 'Sign In',
    registerAccount: 'Create Account',
    forgotPassword: 'Forgot Password',
    resetPassword: 'Reset Password',
    signOut: 'Sign Out',
    emailLabel: 'Official Email ID',
    passwordLabel: 'Password',
    fullNameLabel: 'Full Name',
    departmentLabel: 'Unit / Department',
    newPasswordLabel: 'New Password (min 8 chars)',
    resetTokenLabel: 'One-Time Reset Token',
    cameraToggle: 'Live camera photo (mandatory)',
    cameraCapture: 'Capture Photo',
    cameraRetake: 'Retake',
    cameraRemove: 'Clear',
    cameraStart: 'Enable Camera',
    cameraStop: 'Stop Camera',
    cameraDenied: 'Camera access is required to sign in or register. Please allow camera permission in your browser and try again.',
    cameraRequiredNotice: 'Capture a live camera photo before continuing.',
    otpHeading: 'Verify Login OTP',
    otpLabel: '6-Digit Verification Code',
    otpVerify: 'Verify OTP & Sign In',
    otpResend: 'Resend OTP',
    otpSentHint: 'A 6-digit single-use OTP has been sent to your email:',
    otpDevNotice: 'SMTP is not configured. Set SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, SMTP_FROM_EMAIL, and SMTP_FROM_NAME in server environment secrets.',
    navLoginLogs: 'Login Logs',
    tabChainLedger: 'Chain Ledger',
    tabLoginLogs: 'Login Logs',
    viewSnapshot: 'View Photo',
    snapshotModalTitle: 'Encrypted Login Verification Snapshot',
    evaluatorQuickSwitch: 'Dev Quick Switch',
  },
  hi: {
    brand: 'न्यायवॉल्ट',
    navDashboard: 'डैशबोर्ड',
    navCases: 'मामले',
    navApprovals: 'स्वीकृतियां',
    navAudit: 'ऑडिट खाता',
    navAdmin: 'प्रबंधन एवं केएमएस',
    roleSwitcher: 'सक्रिय भूमिका',
    activeSession: 'सत्र',
    cases: 'सक्रिय मामले',
    sealedVersions: 'सीलबंद संस्करण',
    pendingApprovals: 'लंबित स्वीकृतियां',
    breakGlassAlerts: 'ब्रेक-ग्लास अलर्ट',
    auditEvents: 'श्रृंखलाबद्ध घटनाएं',
    checkpoints: 'हस्ताक्षरित चेकपॉइंट',
    activeKek: 'सक्रिय केईके',
    chainStatus: 'श्रृंखला अखंडता',
    chainValid: 'सत्यापित एवं अक्षुण्ण',
    chainTampered: 'अखंडता विफल',
    verifyChain: 'श्रृंखला सत्यापित करें',
    anchorCheckpoint: 'चेकपॉइंट जोड़ें',
    simulateTamper: 'छेड़छाड़ अनुकरण',
    restoreTamper: 'पंक्ति पुनर्स्थापित करें',
    ingestEvidence: 'साक्ष्य जमा करें',
    exportBundle: 'न्यायालय बंडल (.zip)',
    previewWatermarked: 'वॉटरमार्क पूर्वावलोकन',
    requestApproval: 'स्वीकृति अनुरोध',
    approve: 'स्वीकृत करें',
    deny: 'अस्वीकार करें',
    rotateKek: 'केईके घुमाएं',
    purpose: 'निर्दिष्ट उद्देश्य',
    justification: 'औचित्य',
    breakGlass: 'ब्रेक-ग्लास आपातकालीन',
    rawHash: 'मूल SHA-256',
    sanitizedHash: 'स्वच्छित SHA-256',
    aadBinding: 'एएडी बंधन टपल',
    ingestSeal: 'Ed25519 प्रवेश सील',
    legalHold: 'कानूनी होल्ड',
    wormLock: 'WORM लॉक अवधि',
    separationOfDuties: 'कर्तव्य पृथक्करण',
    ocrConfidence: 'ओसीआर विश्वसनीयता',
    confirmOcrAndSeal: 'ओसीआर पुष्टि एवं सील करें',
    runSanitizer: 'सत्यापित एवं स्वच्छ करें',
    tryRawDownload: 'मूल डाउनलोड रोक जांचें',
    tryDelete: 'कानूनी होल्ड हटाना जांचें',
    backToDashboard: 'डैशबोर्ड',
    backToCase: 'मामले पर लौटें',
    noRecords: 'कोई मेल खाने वाला रिकॉर्ड नहीं मिला।',
    loading: 'सत्यापित वॉल्ट स्थिति लोड हो रही है…',
    dark: 'डार्क',
    light: 'लाइट',
    assigned: 'नियुक्त',
    unassigned: 'अनियुक्त',
    expired: 'समाप्त',
    reviewRequired: 'द्वितीयक समीक्षा आवश्यक',
    reviewed: 'दोहरी समीक्षा पूर्ण',
    publicKeyRegistry: 'केएमएस सार्वजनिक कुंजी रजिस्ट्री',
    immutabilityTriggers: 'SQLite अपरिवर्तनीय ट्रिगर',
    retentionRules: 'वैधानिक संरक्षण नियम',
    usersDirectory: 'अधिकृत अधिकारी',
    recordReview: 'समीक्षा दर्ज करें',
    decisionReason: 'निर्णय कारण',
    cancel: 'रद्द करें',
    close: 'बंद करें',
    filterAll: 'सभी',
    filterAllow: 'अनुमत',
    filterDeny: 'अस्वीकृत',
    filterAlert: 'अलर्ट',
    dashboardHeading: 'साक्ष्य कमान अवलोकन',
    dashboardSub: 'बीएनएसएस 2023, बीएसए 2023, आईटी अधिनियम 2000 और डीपीडीपी अधिनियम 2023 के अनुरूप सीलबंद भंडार।',
    approvalsHeading: 'शासन एवं स्वीकृति कतार',
    approvalsSub: 'गैर-स्वयं स्वीकृति और ब्रेक-ग्लास घटनाओं के लिए अनिवार्य दोहरी समीक्षा।',
    auditHeading: 'अपरिवर्तनीय ऑडिट खाता एवं चेकपॉइंट',
    auditSub: 'मर्कल-आधारित Ed25519 चेकपॉइंट द्वारा सुरक्षित SHA-256 श्रृंखला।',
    adminHeading: 'कुंजी प्रबंधन एवं नीति नियंत्रण',
    adminSub: 'केईके रोटेशन, सार्वजनिक सत्यापन कुंजियां और डेटाबेस अपरिवर्तनीयता ट्रिगर।',
    casesHeading: 'सक्रिय मामला फाइलें',
    casesSub: 'वैधानिक नियुक्तियां, संरक्षण नियम और सीलबंद दस्तावेज़ संस्करण।',
    abacTraceTitle: '4-गेट एबीएसी नीति ट्रेस',
    watermarkedPreviewTitle: 'वॉटरमार्क सर्वर-साइड पूर्वावलोकन',
    versionHistory: 'सीलबंद संस्करण',
    caseAssignments: 'मामला नियुक्तियां',
    sealedDocuments: 'सीलबंद प्रदर्श',
    recentEvents: 'हाल की ऑडिट घटनाएं',
    governanceAlerts: 'लंबित शासन एवं अलर्ट',
    devOnlyNotice: 'केवल डेव छेड़छाड़ जांच',
    signIn: 'साइन इन',
    registerAccount: 'नया खाता बनाएं',
    forgotPassword: 'पासवर्ड भूल गए',
    resetPassword: 'पासवर्ड रीसेट करें',
    signOut: 'साइन आउट',
    emailLabel: 'आधिकारिक ईमेल आईडी',
    passwordLabel: 'पासवर्ड',
    fullNameLabel: 'पूरा नाम',
    departmentLabel: 'इकाई / विभाग',
    newPasswordLabel: 'नया पासवर्ड (न्यूनतम 8 अक्षर)',
    resetTokenLabel: 'एकबारगी रीसेट टोकन',
    cameraToggle: 'लाइव कैमरा फ़ोटो (अनिवार्य)',
    cameraCapture: 'फ़ोटो लें',
    cameraRetake: 'पुनः लें',
    cameraRemove: 'हटाएं',
    cameraStart: 'कैमरा चालू करें',
    cameraStop: 'कैमरा बंद करें',
    cameraDenied: 'साइन इन या पंजीकरण के लिए कैमरा अनुमति अनिवार्य है। कृपया ब्राउज़र में कैमरा अनुमति दें और पुनः प्रयास करें।',
    cameraRequiredNotice: 'आगे बढ़ने से पहले लाइव कैमरा फ़ोटो लेना अनिवार्य है।',
    otpHeading: 'लॉगिन ओटीपी सत्यापित करें',
    otpLabel: '6-अंकों का सत्यापन कोड',
    otpVerify: 'ओटीपी सत्यापित करें एवं साइन इन करें',
    otpResend: 'ओटीपी पुनः भेजें',
    otpSentHint: 'आपके ईमेल पर 6-अंकों का एकबारगी ओटीपी भेजा गया है:',
    otpDevNotice: 'SMTP कॉन्फ़िगर नहीं है। सर्वर Secrets में SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, SMTP_FROM_EMAIL और SMTP_FROM_NAME सेट करें।',
    navLoginLogs: 'लॉगिन लॉग्स',
    tabChainLedger: 'श्रृंखला खाता',
    tabLoginLogs: 'लॉगिन लॉग्स',
    viewSnapshot: 'फ़ोटो देखें',
    snapshotModalTitle: 'एन्क्रिप्टेड लॉगिन सत्यापन फ़ोटो',
    evaluatorQuickSwitch: 'डेव त्वरित स्विच',
  },
};
