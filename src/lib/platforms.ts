// Facts about each code host that the report states. Every value here must
// be checked against a primary source, and dated where it can change.

export interface Platform {
  id: "github" | "gitlab";
  name: string;
  host: string;
  /** Where users manage their SSH keys. */
  keySettings: string;
  /** Minimum RSA size the platform enforces for newly added keys, if any. */
  rsaMinimum?: { bits: number; since: string };
  /** Post-quantum hybrid key exchange methods the platform's SSH server supports. */
  pqKex: string[];
  /** When `pqKex` and "no post-quantum key types" were last checked. */
  checked: string;
  /** Shown on the check page: how many checks the API limit allows. */
  limitNote?: string;
}

// Sources: github.blog/changelog/2026-09-22-security-improvements-for-ssh,
// github.blog/engineering/platform-security/post-quantum-security-for-ssh-access-on-github,
// and `ssh -vv git@github.com` on 2026-11-30.
export const GITHUB: Platform = {
  id: "github",
  name: "GitHub",
  host: "github.com",
  keySettings: "GitHub → Settings → SSH and GPG keys",
  rsaMinimum: { bits: 3072, since: "October 14, 2026" },
  pqKex: ["sntrup761x25519-sha512", "mlkem768x25519-sha256"],
  checked: "November 2026",
  limitNote: "GitHub allows about 20 checks per hour from one network.",
};

// Sources: docs.gitlab.com/user/ssh (supported key types, settings path)
// and `ssh -vv git@gitlab.com` on 2026-11-30 (negotiated mlkem768x25519-sha256).
export const GITLAB: Platform = {
  id: "gitlab",
  name: "GitLab",
  host: "gitlab.com",
  keySettings: "GitLab → your avatar → Edit profile → Access → SSH keys",
  pqKex: ["mlkem768x25519-sha256"],
  checked: "November 2026",
};

export const PLATFORMS = { github: GITHUB, gitlab: GITLAB } as const;
