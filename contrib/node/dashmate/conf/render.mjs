// Renders the dash.conf dashmate writes for its Core service, for one preset, with dashmate's own
// default configs and template renderer. Run it under the platform checkout's Plug'n'Play
// loader (capture.py does):
//   node --require <root>/.pnp.cjs --loader <root>/.pnp.loader.mjs render.mjs <root> <preset>
// Presets: testnet-evonode, local.

import path from 'node:path';
import { pathToFileURL } from 'node:url';

const [root, preset] = process.argv.slice(2);
if (!root || !preset) {
  process.stderr.write('usage: render.mjs <platform checkout> <testnet-evonode|local>\n');
  process.exit(2);
}

const dashmate = path.join(root, 'packages', 'dashmate');
const load = async (rel) => (await import(pathToFileURL(path.join(dashmate, rel)).href)).default;

const getBaseConfig = (await load('configs/defaults/getBaseConfigFactory.js'))();
const renderTemplate = (await load('src/templates/renderTemplateFactory.js'))();

// The values dashmate generates per node or the operator enters. capture.py turns each rendered
// value into a marker, so the fixtures do not depend on them.
const OPERATOR_KEY = '00'.repeat(32);
const TOR_CONTROL = 'torcontrolvalue';

let config;
if (preset === 'testnet-evonode') {
  // `dashmate setup testnet` for an evonode (setupRegularPresetTaskFactory.js) and its
  // configure step (configureNodeTaskFactory.js: the operator key and the node's IP).
  config = (await load('configs/defaults/getTestnetConfigFactory.js'))(null, getBaseConfig)();
  config.set('platform.enable', true);
  config.set('core.masternode.enable', true);
  config.set('platform.drive.tenderdash.mode', 'validator');
  config.set('core.masternode.operator.privateKey', OPERATOR_KEY);
  config.set('externalIp', '203.0.113.10');
} else if (preset === 'local') {
  // `dashmate setup local`, node local_1 (setupLocalPresetTaskFactory.js, i = 0), with the Docker
  // host address it resolves on a default bridge, and its masternode registration step setting
  // the operator key.
  config = (await load('configs/defaults/getLocalConfigFactory.js'))(getBaseConfig)();
  config.set('group', 'local');
  config.set('core.tor.enabled', true);
  config.set('core.tor.control.password', TOR_CONTROL);
  config.set('externalIp', '172.17.0.1');
  config.set('description', 'local node #1');
  config.set('platform.drive.tenderdash.mode', 'validator');
  config.set('core.masternode.operator.privateKey', OPERATOR_KEY);
} else {
  process.stderr.write(`unknown preset ${preset}\n`);
  process.exit(2);
}

const template = path.join(dashmate, 'templates', 'core', 'dash.conf.dot');
process.stdout.write(renderTemplate(template, config.getOptions()));
