// The action's start.
import { main } from './main.js';

process.exitCode = await main(process.env, line => console.log(line));
