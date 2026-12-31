// The action's start.
import { main } from './main.ts';

process.exitCode = await main(process.env, line => console.log(line));
