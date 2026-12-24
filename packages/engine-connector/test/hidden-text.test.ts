/**
 * M30 L1: a save never writes a hidden-text marker to an engine. The agent data filter is
 * handed in (this package does not depend on @fivo/protocol); here it is the real one. Every
 * name and number is made up.
 */
import { describe, expect, it } from 'vitest';
import {
  HIDDEN_PREFIX as PROTOCOL_PREFIX,
  restoreHidden,
  safeText,
} from '../../protocol/src/safe-view';
import {
  HIDDEN_PREFIX,
  SettingsError,
  restoreConfigurationMap,
  restoreGlobalScripts,
} from '../src';
import type { HiddenText } from '../src';

const hidden: HiddenText = {
  restore: (edited, view, kind) => restoreHidden(edited, view, kind),
  show: (text, kind) => safeText(text, kind).text,
};

const code = (fn: () => unknown): string => {
  try {
    fn();
  } catch (error) {
    return error instanceof SettingsError ? error.code : 'other';
  }
  return 'written';
};

describe('hidden text on a save of the global scripts and the configuration map', () => {
  const current = {
    deploy: "var site = 'Velmstead'; // call Quorvath on 555-010-4477\nreturn;",
    undeploy: 'return;',
    preprocessor: 'return message;',
    postprocessor: 'return;',
  };
  const view = safeText(current.deploy, 'code').text;

  it('is the same marker word as the protocol’s', () => {
    expect(HIDDEN_PREFIX).toBe(PROTOCOL_PREFIX);
  });

  it('restored: another line changed, the engine’s literal and comment are put back', () => {
    expect(view).toBe("var site = '[[hidden:text]]'; //[[hidden:text]]\nreturn;");
    const next = { ...current, deploy: view.replace('return;', 'logger.info("deploy");\nreturn;') };
    expect(restoreGlobalScripts(next, current, hidden).deploy).toBe(
      current.deploy.replace('return;', 'logger.info("deploy");\nreturn;'),
    );
  });

  it('refused: a marker on a new line, a marker with no filter, a marker in a value', () => {
    const moved = { ...current, deploy: `${view}\nlogger.info('[[hidden:text]]');` };
    expect(code(() => restoreGlobalScripts(moved, current, hidden))).toBe('hidden_text_changed');
    expect(code(() => restoreGlobalScripts({ ...current, deploy: view }, current))).toBe(
      'hidden_text_changed',
    );
    const map = [{ key: 'site', value: 'Velmstead', comment: 'for Quorvath' }];
    expect(
      code(() =>
        restoreConfigurationMap(
          [{ key: 'site', value: '[[hidden:text]]', comment: '' }],
          map,
          hidden,
        ),
      ),
    ).toBe('hidden_text_changed');
    // The comment as the read showed it goes back as the engine has it.
    const shown = safeText('for Quorvath', 'text').text;
    expect(
      restoreConfigurationMap([{ key: 'site', value: 'other', comment: shown }], map, hidden),
    ).toEqual([{ key: 'site', value: 'other', comment: 'for Quorvath' }]);
  });
});
