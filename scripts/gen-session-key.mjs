#!/usr/bin/env node
/** Print a fresh base64 SESSION_ENCRYPTION_KEY (32 random bytes). */
import { randomBytes } from 'node:crypto';
console.log(randomBytes(32).toString('base64'));
