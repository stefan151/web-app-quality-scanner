import {launch} from '@cloudflare/playwright';
import handler,{AuditStore as Store} from './app.js';
export class AuditStore extends Store { constructor(ctx,env){super(ctx,env,launch);} }
export default handler;
