import cvss from 'ae-cvss-calculator';

const BANDS = [[90, 'critical'], [70, 'high'], [40, 'moderate'], [1, 'low']];
export const bandOf = (score) => BANDS.find(([from]) => score >= from)?.[1] ?? 'unknown';

const VERSIONS = [['CVSS:4.0', cvss.Cvss4P0], ['CVSS:3.1', cvss.Cvss3P1], ['CVSS:3.0', cvss.Cvss3P0]];

/** The official CVSS base score, 0 to 10, shown out of 100. Uses the newest version given. */
export function scoreOf(vectors) {
  for (const [prefix, Calculator] of VERSIONS) {
    const vector = vectors.find((v) => v.startsWith(prefix));
    if (!vector) continue;
    try {
      const { base } = new Calculator(vector).calculateScores();
      if (Number.isFinite(base)) return Math.round(base * 10);
    } catch {
      // A malformed vector is the same as none.
    }
  }
  return null;
}

// Plain words for the weakness type (CWE) in each advisory. Specific types come first, because advisories often list a broad one too.
const MEANINGS = [
  [['CWE-78', 'CWE-77', 'CWE-88'], 'An attacker who controls some input could run their own commands on your server.'],
  [['CWE-94', 'CWE-95', 'CWE-96', 'CWE-1336'], 'An attacker who controls some input could run their own code inside your app.'],
  [['CWE-502'], 'Loading data an attacker has crafted could run their code inside your app.'],
  [['CWE-1321', 'CWE-915'], 'Crafted input can change properties shared by every object in your app, which can break it or get around its checks.'],
  [['CWE-89'], 'An attacker could change your database queries, to read or alter data they should not reach.'],
  [['CWE-79', 'CWE-80'], 'An attacker could run a script in your visitors\' browsers and act as them.'],
  [['CWE-918'], 'An attacker could make your server send requests for them, including to internal systems.'],
  [['CWE-22', 'CWE-23', 'CWE-27', 'CWE-73', 'CWE-59'], 'A crafted path could let an attacker read or write files outside the folder you meant.'],
  [['CWE-347', 'CWE-345', 'CWE-327', 'CWE-326', 'CWE-1259'], 'A security check on signed or encrypted data can be fooled, so forged data may be accepted as real.'],
  [['CWE-287', 'CWE-289', 'CWE-306'], 'An attacker could get past the login or identity check.'],
  [['CWE-639', 'CWE-862', 'CWE-863', 'CWE-284', 'CWE-285', 'CWE-732'], 'Someone could reach data or actions they are not allowed to use.'],
  [['CWE-352'], 'Another website could make a signed-in user\'s browser act on your app without them knowing.'],
  [['CWE-601'], 'A link to your site could send visitors to a site the attacker chose.'],
  [['CWE-444'], 'Two servers can disagree about where a request ends, letting an attacker slip in a hidden one.'],
  [['CWE-93', 'CWE-113'], 'An attacker could add headers of their own to requests or responses.'],
  [['CWE-434'], 'An attacker could upload a file type that should be refused.'],
  [['CWE-200', 'CWE-201', 'CWE-203', 'CWE-204', 'CWE-209', 'CWE-522', 'CWE-532', 'CWE-524'], 'Private information, such as tokens or user data, could leak to someone who should not see it.'],
  [['CWE-1333', 'CWE-407'], 'A short piece of crafted text can take so long to process that your app stops responding.'],
  [['CWE-787', 'CWE-122', 'CWE-120', 'CWE-416', 'CWE-190', 'CWE-680', 'CWE-805'], 'Crafted input can corrupt memory, which can crash your app or, at worst, run an attacker\'s code.'],
  [['CWE-125', 'CWE-126'], 'Crafted input can make the package read memory it should not, which can crash your app or leak data.'],
  [['CWE-362', 'CWE-367', 'CWE-667', 'CWE-412', 'CWE-413'], 'Two things happening at the same moment can break a safety check or a lock.'],
  [['CWE-409'], 'A tiny compressed file can expand until your app runs out of memory.'],
  [['CWE-835', 'CWE-834', 'CWE-674', 'CWE-606'], 'Crafted input can trap your app in work that never ends, so it stops responding.'],
  [['CWE-400', 'CWE-770', 'CWE-789', 'CWE-1284', 'CWE-405', 'CWE-410'], 'An attacker could use up your app\'s memory or processor time, so it slows down or stops for everyone.'],
  [['CWE-248', 'CWE-476', 'CWE-754', 'CWE-755', 'CWE-703'], 'Unexpected input can crash your app.'],
  [['CWE-74', 'CWE-116', 'CWE-117', 'CWE-1286', 'CWE-20'], 'Input is not checked or cleaned properly, so crafted input can make your app do something you did not intend.'],
];

/** What this kind of flaw means for the app, or null when the advisory does not say what kind it is. */
export const explain = (cwes) => MEANINGS.find(([ids]) => ids.some((id) => cwes.includes(id)))?.[1] ?? null;
