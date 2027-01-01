/**
 * Why an engine's certificate stores are not read, in plain words: one source for the finding
 * `cert.inventory_partial`, the Certificates page, the engine's Certificates view and the
 * evidence pack (change certificate-store-reasons).
 *
 * Each reason says four things: which store is not read, why, what Fivo knows all the same,
 * and a next step. A next step is offered, never demanded (principle 11). No sentence says
 * that an engine or a store is in order: a gap is a gap. The words come from stored states,
 * codes and counts only, never from what an engine reports about its operating system.
 */
import type { KeystoreScanCode } from './certificates';

/** The last certificate pass of an engine, as stored. */
export interface CertificateStoresPass {
  plugin: string | null;
  keystoreScan: string | null;
  keystoreScanCode: string | null;
  truststoreScan: string | null;
  truststoreScanCode: string | null;
}
/** How many certificates Fivo has stored of the engine, per source, without those gone. */
export interface StoredCertificateCounts {
  plugin: number;
  handshake: number;
  engineKeystore: number;
  javaTruststore: number;
}
export type CertificateStoreName = 'engine_keystore' | 'java_truststore' | 'plugin';
export interface CertificateStoreReason {
  stores: CertificateStoreName[];
  /** The code the words are for; null where the gateway gave none. */
  code: string | null;
  what: string;
  why: string;
  known: string;
  next: string;
}

interface Words {
  why: string;
  next: string;
}
type Store = 'engine_keystore' | 'java_truststore';

const MACHINE_THAT_CAN =
  'run a gateway on the engine’s machine, if that machine can run one (on Windows: 64-bit Windows 10 version 1607 or Windows Server 2016, or newer)';
const EXCEPTION =
  'If nobody needs this, an admin or approver can accept an exception on the compliance finding.';

const anotherMachine = (plugin: string | null): Words => ({
  why: 'The engine’s address is another machine than the gateway’s, and the gateway reads files only on its own machine. A container counts as a machine of its own. This is by design, not a fault.',
  next:
    plugin === 'ok' || plugin === 'failed'
      ? `Optional: ${MACHINE_THAT_CAN}. The TLS Manager plugin is already on the engine; it does not read these two stores, so the compliance finding stays open. ${EXCEPTION}`
      : `Optional: install the TLS Manager plugin on the engine, or ${MACHINE_THAT_CAN}. The plugin lists the certificates that channels use, but these two stores are still not read with it, so the compliance finding stays open. ${EXCEPTION}`,
});

const WORDS: Record<KeystoreScanCode, (store: Store, plugin: string | null) => Words> = {
  engine_on_another_machine: (_store, plugin) => anotherMachine(plugin),
  properties_unreadable: () => ({
    why: 'The gateway was refused access where it looks for the engine’s settings file (conf/mirth.properties). That file says where the stores are, so the gateway knows neither of them.',
    next: 'Give the gateway’s user read access to that file, and to the keystore file it names. Know the trade: the settings file holds the keystore password, so the gateway’s user can then read that password.',
  }),
  no_properties: () => ({
    why: 'The gateway found no settings file (conf/mirth.properties) that it could tell is this engine’s. A gateway of an older version also says this when the engine runs on another machine, or when it may not read the file.',
    next: 'The gateway’s own log says which folders it tried. If the engine runs on the gateway’s machine, name its folder in the gateway’s settings (mirthHome). If it runs on another machine, the gateway does not read its files, by design.',
  }),
  no_keystore_path: () => ({
    why: 'The engine’s settings file names no keystore file that the gateway can use.',
    next: 'Look at keystore.path in the engine’s conf/mirth.properties.',
  }),
  keystore_unreadable: () => ({
    why: 'The keystore file that the engine’s settings name is not there, or the gateway’s user may not read it.',
    next: 'Check that the file is where the settings say, and give the gateway’s user read access to it. Know the trade: that file holds the engine’s private keys.',
  }),
  keystore_too_large: () => ({
    why: 'The file is larger than 8 MB, the most the gateway reads.',
    next: 'Check that the engine uses the file you expect, and remove entries nobody needs.',
  }),
  keystore_format: () => ({
    why: 'The gateway could not make out the file: it is damaged, or of a format the gateway does not know.',
    next: 'Open the file with a keystore tool on the engine’s machine to see whether it is damaged.',
  }),
  keystore_type_unsupported: () => ({
    why: 'The engine’s settings name a keystore type the gateway does not read. It reads JKS, JCEKS and PKCS12.',
    next: 'Look at keystore.type in the engine’s conf/mirth.properties.',
  }),
  integrity_check_failed: (store) =>
    store === 'java_truststore'
      ? {
          why: 'The file did not pass its own check with the password every Java is delivered with: it has another password, or it was changed or damaged.',
          next: 'The gateway knows no other password for this store. If the password was changed on purpose, the store stays not read.',
        }
      : {
          why: 'The file did not pass its own check with the password in the engine’s settings: the password is not the one of this file, or the file was changed or damaged.',
          next: 'Check that keystore.path and keystore.storepass in the engine’s conf/mirth.properties belong together.',
        },
  no_java_home: () => ({
    why: 'The gateway found no Java folder for this engine: none inside the engine’s folder, and no JAVA_HOME for the gateway itself.',
    next: 'Set JAVA_HOME for the gateway to the Java the engine runs on.',
  }),
  truststore_unreadable: () => ({
    why: 'The trust store file (cacerts) is not in the Java folder the gateway found, or the gateway’s user may not read it.',
    next: 'Check that this is the Java the engine runs on, and give the gateway’s user read access to its cacerts file.',
  }),
};

const OFF: Words = {
  why: 'The reading of stores is off on the gateway: someone switched it off, or the gateway’s settings file has an error.',
  next: 'To read the stores, switch keystoreScan on in the gateway’s settings, or correct that file. If it is off on purpose, leave it.',
};
const NO_REASON: Words = {
  why: 'The read stopped and the gateway gave no reason.',
  next: 'The next pass tries again. If this stays, look at the gateway’s own log.',
};
const unknownCode = (code: string): Words => ({
  why: `The gateway gave a reason that this version of Fivo has no words for: ${code}.`,
  next: 'Look at the gateway’s own log. A newer version of Fivo may have words for it.',
});

const wordsOf = (
  store: Store,
  state: string,
  code: string | null,
  plugin: string | null,
): Words => {
  if (state === 'off') return OFF;
  if (code === null) return NO_REASON;
  return Object.hasOwn(WORDS, code)
    ? WORDS[code as KeystoreScanCode](store, plugin)
    : unknownCode(code);
};

const WHAT: Record<string, string> = {
  engine_keystore: 'The engine keystore is not read.',
  java_truststore: 'The Java trust store is not read.',
  'engine_keystore,java_truststore': 'The engine keystore and the Java trust store are not read.',
  plugin: 'The stores of the TLS Manager plugin were not read in the last pass.',
};

const certificates = (n: number): string =>
  n === 1 ? '1 certificate' : `${n.toLocaleString('en-US')} certificates`;

function knownWords(
  stores: readonly CertificateStoreName[],
  plugin: string | null,
  counts: StoredCertificateCounts | undefined,
): string {
  const out: string[] = [];
  if (counts === undefined) {
    out.push('What Fivo read from other sources is on the engine’s Certificates view.');
  } else {
    out.push(
      counts.handshake > 0
        ? `Fivo has ${certificates(counts.handshake)} that the gateway saw at TLS handshakes.`
        : 'Fivo has no certificate from a TLS handshake.',
    );
    if (stores.includes('plugin')) {
      if (counts.plugin > 0) {
        out.push(`Of the plugin it has ${certificates(counts.plugin)} from an earlier read.`);
      }
    } else if (plugin === 'ok') {
      out.push(`It has ${certificates(counts.plugin)} from the stores of the TLS Manager plugin.`);
    } else if (plugin === 'not_installed') {
      out.push('The TLS Manager plugin is not on the engine.');
    } else if (plugin === 'failed') {
      out.push('The TLS Manager plugin could not be read in the last pass.');
    }
    const earlier =
      (stores.includes('engine_keystore') ? counts.engineKeystore : 0) +
      (stores.includes('java_truststore') ? counts.javaTruststore : 0);
    if (earlier > 0) out.push(`It has ${certificates(earlier)} from an earlier read.`);
  }
  const missing = [
    ...(stores.includes('engine_keystore')
      ? ['entries of the engine keystore that no other source shows']
      : []),
    ...(stores.includes('java_truststore') ? ['what the Java trust store holds now'] : []),
    ...(stores.includes('plugin') ? ['what the plugin’s stores hold now'] : []),
  ];
  out.push(`Not known: ${missing.join(', and ')}.`);
  return out.join(' ');
}

/**
 * The stores of one engine that are not read, each with its reason; two stores with the same
 * reason are one entry. Empty when the last pass read all of them. `counts` is left out where
 * only the pass is at hand: the words then give no numbers.
 */
export function certificateStoreReasons(
  pass: CertificateStoresPass,
  counts?: StoredCertificateCounts,
): CertificateStoreReason[] {
  const { plugin } = pass;
  const unread: { store: Store; state: string; code: string | null }[] = [];
  if (pass.keystoreScan !== null && pass.keystoreScan !== 'ok') {
    unread.push({
      store: 'engine_keystore',
      state: pass.keystoreScan,
      code: pass.keystoreScanCode,
    });
  }
  if (pass.truststoreScan !== null && pass.truststoreScan !== 'ok') {
    unread.push({
      store: 'java_truststore',
      state: pass.truststoreScan,
      code: pass.truststoreScanCode,
    });
  }
  const reasons: CertificateStoreReason[] = [];
  const add = (stores: CertificateStoreName[], code: string | null, words: Words): void => {
    reasons.push({
      stores,
      code,
      what: WHAT[stores.join(',')] as string,
      why: words.why,
      known: knownWords(stores, plugin, counts),
      next: words.next,
    });
  };
  const words = unread.map((one) => wordsOf(one.store, one.state, one.code, plugin));
  const [first, second] = unread;
  if (first && second && words[0]?.why === words[1]?.why) {
    add([first.store, second.store], first.code, words[0] as Words);
  } else {
    unread.forEach((one, at) => add([one.store], one.code, words[at] as Words));
  }
  if (plugin === 'failed') {
    add(['plugin'], null, {
      why: 'The gateway asked the engine for the certificates of the plugin and got no answer it could use.',
      next: 'The next pass asks again. If this stays, check that the gateway’s account on the engine may use the plugin.',
    });
  }
  return reasons;
}

/** An engine with no stored pass: nothing is said of its stores, read or not. */
export const NO_CERTIFICATE_PASS =
  'Fivo has stored no certificate pass of this engine yet, so it does not know whether its certificate stores can be read.';
