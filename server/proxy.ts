import { IAdvancedProxySession, bindSocket, DbRawCommand, ResponseCode } from 'pg-server';
import { DbResponseParser } from 'pg-server/protocol/response-parser';
import { CommandWriter } from 'pg-server/protocol/command-writer';

import fs from 'fs';
import path from 'path';
import * as net from 'net';
import * as tls from 'tls';

import { QueryAnalyzer } from './query_analyzer';

import argv from './args';

// Import SEA helpers lazily to avoid pulling them in when not bundled.
import { isSea, getAsset } from 'node:sea';

export const queryAnalyzer = new QueryAnalyzer(argv.db);

function debug(message: string, ...args: any[]) {
    if (argv.verbose) {
        console.log(message, ...args);
    }
}

enum CommandType {
    Startup = 0,
    Query = 81,
    Parse = 80,
    Bind = 66,
    Describe = 68,
    Execute = 69,
    Sync = 83,
    Terminate = 88,
}

interface BaseCommand {
    type: CommandType;
}

interface StartupCommand extends BaseCommand {
    type: CommandType.Startup;
    version: { major: number; minor: number };
    options: { [key: string]: string };
}

interface QueryCommand extends BaseCommand {
    type: CommandType.Query;
    query: string;
}

interface ParseCommand extends BaseCommand {
    type: CommandType.Parse;
    query: string;
    queryName: string;
}

interface BindCommand extends BaseCommand {
    type: CommandType.Bind;
    portal: string;
    statement: string;
    parameters: any[];
}

interface DescribeCommand extends BaseCommand {
    type: CommandType.Describe;
    portalType: string;
    name?: string;
}

interface ExecuteCommand extends BaseCommand {
    type: CommandType.Execute;
    portal: string;
    rows: number;
}

interface SyncCommand extends BaseCommand {
    type: CommandType.Sync;
}

interface TerminateCommand extends BaseCommand {
    type: CommandType.Terminate;
}

type Command = StartupCommand | QueryCommand | ParseCommand | BindCommand |
    DescribeCommand | ExecuteCommand | SyncCommand | TerminateCommand;


class AdvancedPostgresProxySession implements IAdvancedProxySession {
    private queryStack: Array<{ query: string, params: any[] }> = [];
    private sessionId: string;

    constructor() {
        this.sessionId = Math.random().toString(36).substring(2, 15) + Math.random().toString(36).substring(2, 15);
    }

    onConnect(socket: net.Socket) {
        // debug('👤 Client connected, IP: ', socket.remoteAddress);
    }

    async initSecondaryDbConnection() {
    }

    async onCommand({ command, getRawData }: DbRawCommand, { client, db }: any) {
        const typedCommand = ((command: any): any => {

            switch (command.type) {
                case CommandType.Startup:
                case CommandType.Query:
                case CommandType.Describe:
                case CommandType.Execute:
                    return command as StartupCommand | QueryCommand | DescribeCommand | ExecuteCommand;
                case CommandType.Parse:
                    return {
                        type: CommandType.Parse,
                        query: command.query,
                        queryName: command.queryName
                    };
                case CommandType.Bind:
                    return {
                        type: CommandType.Bind,
                        portal: command.portal,
                        statement: command.statement,
                        parameters: command.values
                    };
                case CommandType.Sync:
                    return { type: CommandType.Sync };
                case CommandType.Terminate:
                    return { type: CommandType.Terminate };
                default:
                    // debug(`Unknown command type: ${command.type} ${CommandType[command.type]}`);
            }
        })(command);

        await this.processCommand(typedCommand, client, db, getRawData);
    }

    async onResult(result: any, { client, db }: any) {
        // The raw bytes have already been sent to the client upstream. We only care about
        // inspecting the response metadata here.

        debug(`[proxy] onResult called, response type: ${result.response.type}, ResponseCode.ReadyForQuery: ${ResponseCode.ReadyForQuery}`);

        if (result.response.type === ResponseCode.ReadyForQuery) {
            debug('[proxy] ReadyForQuery received, checking query stack');
            if (this.queryStack.length > 0) {
                const query = this.queryStack.pop();
                if (query) {
                    this.logQuery(query);
                }
            }
        }
    }

    private async processCommand(command: Command, client: any, db: any, getRawData: () => Buffer) {
        // In raw TCP proxy mode, data is already sent to backend, so we only log here
        debug(`[proxy] processCommand analyzing command type: ${command?.type || 'Unknown'}`);

        if (!command) {
            return;
        }

        switch (command.type) {
            case CommandType.Query:
                debug(`[proxy] Query command detected: ${(command as QueryCommand).query?.substring(0, 50)}`);
                this.queryStack.push({ query: (command as QueryCommand).query, params: [] });
                break;
            case CommandType.Parse:
                debug(`[proxy] Parse command detected: ${(command as ParseCommand).query?.substring(0, 50)}`);
                this.queryStack.push({ query: (command as ParseCommand).query, params: [] });
                break;
            case CommandType.Bind:
                debug(`[proxy] Bind command detected`);
                if (this.queryStack.length > 0) {
                    const lastQuery = this.queryStack[this.queryStack.length - 1];
                    lastQuery.params = (command as BindCommand).parameters;
                }
                break;
            case CommandType.Execute:
                debug(`[proxy] Execute command detected`);
                // The query will be executed now
                break;
        }
    }

    private async logQuery(query: { query: string, params: any[] }) {
        debug(`[proxy] logQuery called for: ${query.query?.substring(0, 50)}`);

        if(query.query.trim() == 'BEGIN' || query.query.trim() == 'COMMIT' || query.query.trim() == 'ROLLBACK') {
            debug('[proxy] Skipping transaction control query');
            return;
        }
        try {
            debug('[proxy] Analyzing query...');
            const analysis = await queryAnalyzer.analyze({query: query.query, params: query.params});
            if (analysis) {
                debug('[proxy] Saving analysis...');
                await queryAnalyzer.saveAnalysis(analysis);
                debug('[proxy] Query logged successfully!');
            } else {
                debug('[proxy] Analysis returned null/undefined');
            }
        } catch (error) {
            console.error('Error analyzing query:', error);
            console.error('Did you try connecting to a database different than the one you are running dbpill on? In that case, proxy may still work, but queries will fail to get analyzed.');
        }
    }
}

// === TLS MITM settings ===
const diskKeyPath = path.resolve(__dirname, '../credentials/proxy.key');
const diskCertPath = path.resolve(__dirname, '../credentials/proxy.crt');

function loadCredential(filePath: string, assetKey: string): Buffer | null {
    if (fs.existsSync(filePath)) {
        return fs.readFileSync(filePath);
    }
    if (isSea()) {
        try {
            const data = getAsset(assetKey);
            return Buffer.from(data);
        } catch {}
    }
    return null;
}

const keyBuf = loadCredential(diskKeyPath, 'credentials/proxy.key');
const certBuf = loadCredential(diskCertPath, 'credentials/proxy.crt');

if (!keyBuf || !certBuf) {
    console.error('[proxy] TLS key or certificate not found on disk or in SEA assets.');
    console.error('Expected either:');
    console.error(`  Disk key : ${diskKeyPath}`);
    console.error(`  Disk cert: ${diskCertPath}`);
    console.error('Or corresponding entries in sea-config.json under "credentials/".');
    process.exit(1);
}

const TLS_SERVER_OPTS: tls.TlsOptions = {
    key: keyBuf,
    cert: certBuf,
    requestCert: false,
    rejectUnauthorized: false,
    secureProtocol: 'TLS_method', // Support all TLS versions
    honorCipherOrder: true,
    ciphers: 'HIGH:!aNULL:!eNULL:!EXPORT:!DES:!RC4:!MD5:!PSK:!SRP:!CAMELLIA',
};

// Log certificate info
debug('[proxy] Certificate loaded successfully');
debug('[proxy] Key bytes:', keyBuf.length, 'cert bytes:', certBuf.length);

// Parse backend details from the provided connection string
const dbUrl = new URL(argv.db as string);
const backendHost = dbUrl.hostname || 'localhost';
const backendPort = Number(dbUrl.port) || 5432;

function createBackendSocket(): net.Socket {
    // For local development we speak plain PG protocol to the real DB.
    // If you need TLS on the backend leg, swap this for tls.connect(...) again.
    debug(`[proxy] Creating backend socket to ${backendHost}:${backendPort}`);
    const socket = net.connect({ host: backendHost, port: backendPort });

    socket.on('connect', () => {
        debug(`[proxy] Backend socket connected to ${backendHost}:${backendPort}`);
    });

    socket.on('error', (err) => {
        debug(`[proxy] Backend socket error: ${err.message}`);
    });

    socket.on('close', (hadError) => {
        debug(`[proxy] Backend socket closed. Had error: ${hadError}`);
    });

    // No timeout - let the connection stay open as long as needed
    socket.setNoDelay(true);

    return socket;
}

// Helper function to construct proxy URL - exported for use in run.ts and run_executable.ts
export function buildProxyUrl(listener: net.Server): string {
    const addressInfo = listener.address();
    // Default values if we cannot determine from addressInfo
    let proxyHost: string = 'localhost';
    let proxyPort: number = Number(argv.proxyPort);

    if (typeof addressInfo === 'object' && addressInfo !== null) {
        proxyPort = addressInfo.port;
        // When listening on all interfaces Node may report '::' (IPv6 any) or '0.0.0.0' (IPv4 any).
        // In that case, default to localhost for a cleaner string developers can copy-paste.
        proxyHost = (addressInfo.address === '::' || addressInfo.address === '0.0.0.0') ? 'localhost' : addressInfo.address;
    }

    // Clone the original DB URL but swap host and port for the proxy ones.
    const proxyUrl = new URL(argv.db as string);
    proxyUrl.hostname = proxyHost;
    proxyUrl.port = String(proxyPort);

    return proxyUrl.toString();
}

// Pure TCP proxy without pg-server parsing - just forward raw bytes
function startPgProxy(clientSock: net.Socket, pending?: Buffer) {
    const session = new AdvancedPostgresProxySession();
    session.onConnect?.(clientSock);

    const dbSock = createBackendSocket();

    debug(`[proxy] startPgProxy called. Pending buffer length: ${pending ? pending.length : 'undefined'}, socket is TLS: ${clientSock instanceof tls.TLSSocket}`);

    // Setup for parsing in the background (for logging only)
    const dbWriter = new CommandWriter(dbSock);

    // Create a fake writer for the parties object (used for error handling)
    const fakeWriter = {
        error: (msg: string) => {
            console.error('[proxy] Sending error to client:', msg);
            // Send PostgreSQL error message
            const errBuf = Buffer.from(`E\x00\x00\x00\x00SERROR\x00C00000\x00M${msg}\x00\x00`);
            errBuf.writeUInt32BE(errBuf.length - 1, 1);
            clientSock.write(errBuf);
        }
    };

    // Initialize parties immediately so it's available in callbacks
    const parties: { client: any; db: CommandWriter } = { client: fakeWriter, db: dbWriter };
    debug('[proxy] parties initialized');

    // Parse backend responses for ReadyForQuery detection
    const responseParser = new DbResponseParser();
    console.log('[proxy] ✓ Response parser initialized');

    // Simple manual parser for extracting SQL queries from raw bytes
    function parseQueryFromBytes(data: Buffer): string | null {
        if (data.length < 5) return null;

        const msgType = data[0];
        // 'Q' = 81 (Simple Query)
        // 'P' = 80 (Parse - Extended Query Protocol)
        if (msgType === 81) { // Simple Query
            const length = data.readUInt32BE(1);
            if (data.length >= length + 1) {
                // Query string starts at byte 5, null-terminated
                const queryBytes = data.slice(5, 5 + length - 5);
                return queryBytes.toString('utf8').replace(/\0/g, '');
            }
        } else if (msgType === 80) { // Parse (Extended Query)
            try {
                const length = data.readUInt32BE(1);
                if (data.length >= length + 1) {
                    let offset = 5;
                    // Skip statement name (null-terminated string)
                    while (offset < data.length && data[offset] !== 0) offset++;
                    offset++; // Skip null terminator

                    if (offset < data.length) {
                        // Query string (null-terminated)
                        const queryEnd = data.indexOf(0, offset);
                        if (queryEnd !== -1) {
                            return data.slice(offset, queryEnd).toString('utf8');
                        }
                    }
                }
            } catch (err) {
                debug(`[proxy] Error parsing Parse message: ${(err as Error).message}`);
            }
        }
        return null;
    }

    // Monitor client socket data for debugging
    let clientDataCount = 0;
    let totalParsedCommands = 0;

    // Forward client data to backend (raw passthrough)
    clientSock.on('data', (data) => {
        clientDataCount++;
        const msgType = data[0];
        console.log(`[DATA] Client→Backend: ${data.length} bytes, type=${msgType}`);
        debug(`[proxy] Client data #${clientDataCount}: ${data.length} bytes, forwarding to backend`);
        debug(`[proxy] Client data hex (first 32 bytes): ${data.slice(0, Math.min(32, data.length)).toString('hex')}`);

        // Forward raw data to backend
        dbSock.write(data);

        // Try to extract SQL query for logging
        const queryText = parseQueryFromBytes(data);
        if (queryText) {
            totalParsedCommands++;
            console.log(`[QUERY] ✓ Extracted query #${totalParsedCommands}: ${queryText.substring(0, 60)}${queryText.length > 60 ? '...' : ''}`);

            // Add to query stack for logging when ReadyForQuery is received
            if (session) {
                const mockCommand: QueryCommand = {
                    type: CommandType.Query,
                    query: queryText
                };
                const mockRawCmd = {
                    command: mockCommand,
                    getRawData: () => data
                };
                (session as AdvancedPostgresProxySession).onCommand(mockRawCmd as any, parties);
            }
        }
    });

    // Forward backend responses to client (raw passthrough)
    dbSock.on('data', (buf) => {
        debug(`[proxy] Backend data received: ${buf.length} bytes, forwarding to client`);
        debug(`[proxy] Backend data hex (first 32 bytes): ${buf.slice(0, 32).toString('hex')}`);

        // Forward raw data to client
        clientSock.write(buf);

        // Parse in background for logging (don't block the proxy)
        try {
            responseParser.parse(buf, (res) => {
                debug(`[proxy] Parsed backend response type: ${res.response.type}`);
                if (session.onResult && parties) {
                    session.onResult(res, parties);
                }
            });
        } catch (err) {
            debug(`[proxy] Error parsing backend response (non-fatal): ${(err as Error).message}`);
        }
    });

    dbSock.on('error', (e) => {
        console.error('[proxy] Backend DB connection error:', e);
        clientSock.destroy();
    });

    dbSock.on('close', () => {
        debug('[proxy] Backend DB connection closed.');
        clientSock.destroy();
    });

    dbSock.setNoDelay(true);

    clientSock.on('error', (err) => {
        console.error('[proxy] Client socket error:', err);
        dbSock.destroy();
    });

    clientSock.on('close', (hadError) => {
        debug(`[proxy] Client socket closed. Had error: ${hadError}`);
        if (dbSock && !dbSock.destroyed) {
             dbSock.destroy();
        }
    });

    // If we have pending bytes (Startup message), send them to backend
    if (pending && pending.length) {
        console.log(`[PENDING] Forwarding ${pending.length} bytes (Startup message) to backend`);
        debug(`[proxy] Forwarding ${pending.length} pending bytes to backend`);
        dbSock.write(pending);
        // Startup messages don't need logging, so we just forward them
    }
}

// === Listener that understands PostgreSQL SSLRequest handshake ===
const listener = net.createServer((rawClient) => {
    debug('[proxy] TCP connection accepted from', rawClient.remoteAddress, 'port', rawClient.remotePort);

    rawClient.on('error', (err) => {
        console.error('[proxy] rawClient error (pre-TLS):', err);
    });

    let hasReceivedData = false;

    const handleFirstData = (first8: Buffer) => {
        if (hasReceivedData) return;
        hasReceivedData = true;

        debug('[proxy] Received first data chunk:', first8.slice(0, Math.min(first8.length, 8)).toString('hex'));

        const isSSLRequest = first8.length >= 8 && first8.readUInt32BE(4) === 0x04d2162f;

        if (isSSLRequest) {
            debug('[proxy] Detected SSLRequest, upgrading to TLS');
            // Tell client we support TLS, then upgrade
            rawClient.write('S');
            debug('[proxy] Sent S response, creating TLS socket...');
            const tlsClient = new tls.TLSSocket(rawClient, { ...TLS_SERVER_OPTS, isServer: true });
            debug('[proxy] TLS socket created, waiting for handshake...');

            // Add comprehensive TLS event logging
            tlsClient.on('keylog', (line) => {
                debug('[proxy] TLS keylog:', line.toString());
            });

            tlsClient.on('session', (session) => {
                debug('[proxy] TLS session established, length:', session.length);
            });

            tlsClient.on('secureConnect', () => {
                debug('[proxy] secureConnect fired!');
                debug('[proxy] TLS version:', tlsClient.getProtocol());
                debug('[proxy] TLS cipher:', tlsClient.getCipher());
                debug('[proxy] TLS authorized:', tlsClient.authorized);
                debug('[proxy] TLS server name:', (tlsClient as any).servername || 'none');
            });

            tlsClient.on('OCSPResponse', (response) => {
                debug('[proxy] OCSP response received');
            });

            tlsClient.on('error', (err) => {
                console.error('[proxy] tlsClient error during/after handshake:', err);
                console.error('[proxy] Error code:', err.code);
                console.error('[proxy] Error errno:', (err as any).errno);
            });

            tlsClient.on('close', (hadError) => {
                debug(`[proxy] tlsClient closed during/after handshake. Had error: ${hadError}`);
            });
            tlsClient.on('connect', () => {
                debug('[proxy] tlsClient connect event fired');
            });
            tlsClient.on('lookup', () => {
                debug('[proxy] tlsClient lookup event fired');
            });
            tlsClient.on('ready', () => {
                debug('[proxy] tlsClient ready event fired');
            });
            tlsClient.on('timeout', () => {
                debug('[proxy] tlsClient timeout event fired');
            });

            // Once we receive the first decrypted Postgres packet, start full proxying
            tlsClient.once('data', (firstPg) => {
                debug('[proxy] Received first Postgres bytes after TLS handshake:', firstPg.slice(0, 32).toString('hex'));
                startPgProxy(tlsClient, firstPg);
            });

            // Safety timeout – if we never get Postgres data, terminate
            const tlsTimeout = setTimeout(() => {
                console.warn('[proxy] TLS handshake appeared to stall (no Postgres data within 10s)');
                tlsClient.destroy();
            }, 10000);

            tlsClient.on('data', () => clearTimeout(tlsTimeout));
            tlsClient.on('close', () => clearTimeout(tlsTimeout));
        } else {
            debug('[proxy] No SSLRequest detected, proceeding with plain text');
            // No TLS – proceed as plain text (pass along the bytes we already read)
            startPgProxy(rawClient, first8);
        }
    };

    // Register listeners to capture the very first bytes as soon as they arrive, without waiting for the fallback timeout
    rawClient.once('data', handleFirstData);
    rawClient.once('readable', () => {
        const chunkBuf = rawClient.read();
        if (chunkBuf) {
            handleFirstData(chunkBuf);
        }
    });

    // Use both 'data' and 'readable' events to catch data
    const chunk = rawClient.read(0);  // just triggers the 'readable', no drain

    rawClient.on('close', () => {
        debug('[proxy] rawClient closed');
    });
});

function startListener(): Promise<net.Server> {
    return new Promise((resolve, reject) => {
        listener.listen(argv.proxyPort as number, () => {
            const addressInfo = listener.address();
            const actualPort = typeof addressInfo === 'object' && addressInfo !== null ? addressInfo.port : Number(argv.proxyPort);
            debug(`[proxy] PostgreSQL proxy listening on port ${actualPort} (TLS MITM ready, IPv4/IPv6)`);
            resolve(listener);
        });
    });
}

// Export the listener so other modules can access it for logging the proxy URL
export { startListener, listener };
