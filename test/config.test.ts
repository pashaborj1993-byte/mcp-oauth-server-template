import { describe, expect, it } from 'vitest';
import { canonicalResource, loadConfig } from '../src/config.js';

describe('config', () => {
  it('derives the canonical resource URI', () => {
    const c = loadConfig({ PUBLIC_URL: 'https://MCP.example.com/', MCP_PATH: '/mcp' });
    expect(canonicalResource(c.resourceUrl)).toBe('https://mcp.example.com/mcp');
    expect(c.issuer).toBe('https://MCP.example.com');
    expect(c.allowedHosts).toEqual(['mcp.example.com']);
  });

  it('refuses insecure production settings', () => {
    expect(() => loadConfig({ NODE_ENV: 'production', PUBLIC_URL: 'http://mcp.example.com' })).toThrow(/https/);
    expect(() => loadConfig({ NODE_ENV: 'production', PUBLIC_URL: 'https://mcp.example.com' })).toThrow(/AS_SIGNING_KEY/);
  });

  it('requires an issuer in external mode', () => {
    expect(() => loadConfig({ AUTH_MODE: 'external' })).toThrow(/AUTH_ISSUER/);
  });

  it('parses durations', () => {
    const c = loadConfig({ ACCESS_TOKEN_TTL: '15m', REFRESH_TOKEN_TTL: '7d', REFRESH_TOKEN_ABSOLUTE_TTL: '30d' });
    expect(c.ACCESS_TOKEN_TTL).toBe(900);
    expect(c.REFRESH_TOKEN_TTL).toBe(604800);
  });
});
