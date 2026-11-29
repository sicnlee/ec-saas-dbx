import { describe, expect, it } from "vitest";
import type { ConnectionConfig, SavedSqlFile, SavedSqlFolder, SavedSqlLibrary, SidebarLayout, TunnelProfile } from "@/types/database";
import { buildConnectionConfigBundle, parseConnectionConfigObject, prepareConnectionConfigImport, scrubConnectionForPlaintextExport, scrubTunnelProfileForPlaintextExport, selectConnectionConfigBundle, snapshotConnectionsForExport, type ConnectionConfigBundle } from "./connectionConfigTransfer";

function conn(id: string, name: string, extras: Partial<ConnectionConfig> = {}): ConnectionConfig {
  return {
    id,
    name,
    db_type: "mysql",
    host: "127.0.0.1",
    port: 3306,
    username: "root",
    password: "secret",
    ...extras,
  };
}

const layout: SidebarLayout = {
  groups: [
    { id: "prod", name: "Prod", collapsed: false },
    { id: "dev", name: "Dev", collapsed: false },
  ],
  order: [
    {
      type: "group",
      id: "prod",
      children: [
        { type: "connection", id: "a" },
        { type: "connection", id: "b" },
      ],
    },
    {
      type: "group",
      id: "dev",
      children: [{ type: "connection", id: "c" }],
    },
    { type: "connection", id: "d" },
  ],
};

const tunnel1 = { type: "ssh", id: "tunnel-1", host: "bastion-1", port: 22, user: "root" } as TunnelProfile;
const tunnel2 = { type: "ssh", id: "tunnel-2", host: "bastion-2", port: 22, user: "root" } as TunnelProfile;

describe("connectionConfigTransfer", () => {
  it("filters connections, empty groups, and unused tunnel profiles", () => {
    const connections = [
      conn("a", "A", { transport_layers: [{ type: "ssh", id: "layer-a", host: "", port: 22, user: "", profile_id: "tunnel-1" }] }),
      conn("b", "B", { transport_layers: [{ type: "ssh", id: "layer-b", host: "", port: 22, user: "", profile_id: "tunnel-2" }] }),
      conn("c", "C", { transport_layers: [{ type: "ssh", id: "layer-c", host: "", port: 22, user: "", profile_id: "tunnel-1" }] }),
      conn("d", "D"),
    ];

    const bundle = buildConnectionConfigBundle(connections, layout, [tunnel1, tunnel2], ["a", "c"]);
    expect(bundle.connections.map((connection) => connection.id)).toEqual(["a", "c"]);
    expect(bundle.layout?.groups.map((group) => group.name)).toEqual(["Prod", "Dev"]);
    expect(bundle.tunnelProfiles?.map((profile) => profile.id)).toEqual(["tunnel-1"]);
    expect(bundle.connections.some((connection) => connection.id === "b")).toBe(false);
  });

  it("keeps a shared tunnel profile only once", () => {
    const connections = [conn("a", "A", { transport_layers: [{ type: "ssh", id: "layer-a", host: "", port: 22, user: "", profile_id: "tunnel-1" }] }), conn("c", "C", { transport_layers: [{ type: "ssh", id: "layer-c", host: "", port: 22, user: "", profile_id: "tunnel-1" }] })];
    const bundle = buildConnectionConfigBundle(connections, null, [tunnel1, tunnel1, tunnel2], ["a", "c"]);
    expect(bundle.tunnelProfiles).toEqual([tunnel1]);
  });

  it("exports the full set when no selection is provided", () => {
    const connections = [conn("a", "A"), conn("b", "B"), conn("c", "C"), conn("d", "D")];
    const bundle = buildConnectionConfigBundle(connections, layout, [tunnel1], undefined);
    expect(bundle.connections.map((connection) => connection.id)).toEqual(["a", "b", "c", "d"]);
    expect(bundle.layout?.order.some((entry) => entry.type === "connection" && entry.id === "d")).toBe(true);
  });

  it("snapshots inherited timeouts before filtering", () => {
    const exported = snapshotConnectionsForExport([conn("a", "A", { connect_timeout_inherit: true, connect_timeout_secs: 99, query_timeout_inherit: true, query_timeout_secs: 99 })], {
      connectTimeoutSecs: () => 7,
      queryTimeoutSecs: () => 12,
    });
    expect(exported[0]).toMatchObject({
      connect_timeout_secs: 7,
      connect_timeout_inherit: true,
      query_timeout_secs: 12,
      query_timeout_inherit: true,
    });
  });

  it("preserves the per-connection automatic table loading opt-in", () => {
    const source = conn("large-schema", "Large schema", { sidebar_auto_load_all_tables: true });
    const serialized = JSON.parse(JSON.stringify(buildConnectionConfigBundle([source], null, [])));
    const parsed = parseConnectionConfigObject(serialized);
    const imported = prepareConnectionConfigImport(parsed, [], [], () => "imported-id");

    expect(parsed.connections[0].sidebar_auto_load_all_tables).toBe(true);
    expect(imported.connections[0]).toMatchObject({ id: "imported-id", sidebar_auto_load_all_tables: true });
  });

  it("keeps the fixed SSH local port through snapshot, plaintext scrub, and import", () => {
    const source = conn("tunnelled", "Tunnelled", { transport_layers: [{ type: "ssh", id: "layer", host: "bastion", port: 22, user: "root", password: "ssh-password", local_port: 4059 }] });
    const snapshot = snapshotConnectionsForExport([source], { connectTimeoutSecs: () => 7, queryTimeoutSecs: () => 12 });
    const scrubbed = scrubConnectionForPlaintextExport(snapshot[0]);
    const serialized = JSON.parse(JSON.stringify(buildConnectionConfigBundle([scrubbed], null, [])));
    const imported = prepareConnectionConfigImport(parseConnectionConfigObject(serialized), [], [], () => "imported-id");

    expect(snapshot[0].transport_layers?.[0]).toMatchObject({ local_port: 4059 });
    expect(scrubbed.transport_layers?.[0]).toMatchObject({ local_port: 4059, password: "" });
    expect(imported.connections[0].transport_layers?.[0]).toMatchObject({ local_port: 4059, host: "bastion" });
  });

  it("keeps stable ids and removes secrets from plaintext exports", () => {
    const exported = scrubConnectionForPlaintextExport(
      conn("stable", "A", {
        password: "db-password",
        init_script: "CREATE USER secret",
        connection_string: "postgres://user:password@host/db",
        url_params: "applicationName=dbx&PASSWORD=url-password&sslmode=require",
        connection_secrets: { api_token: "plugin-token" },
        transport_layers: [{ type: "ssh", id: "layer", host: "bastion", port: 22, user: "root", password: "ssh-password", key_passphrase: "key-password" }],
        external_config: { auth: { password: "nested-password" }, safe: "value" },
      }),
    );
    expect(exported.id).toBe("stable");
    expect(exported.password).toBe("");
    expect(exported.connection_secrets).toEqual({});
    expect(JSON.stringify(exported)).not.toContain("db-password");
    expect(JSON.stringify(exported)).not.toContain("nested-password");
    expect(JSON.stringify(exported)).not.toContain("plugin-token");
    expect(exported.url_params).toBe("applicationName=dbx&PASSWORD=&sslmode=require");
    expect(JSON.stringify(exported)).not.toContain("url-password");
    expect(scrubTunnelProfileForPlaintextExport({ type: "http_tunnel", id: "t", url: "https://example", token: "token" })).toMatchObject({ id: "t", token: "" });
  });

  it("redacts structured API key auth without removing unrelated values or mutating the source", () => {
    const source = conn("mq", "MQ", {
      external_config: {
        auth: { kind: "apiKey", header: "X-Api-Key", value: "api-key-secret" },
        value: "public-root",
        nested: [{ auth: { kind: "apiKey", header: "Authorization", value: "nested-api-key" } }, { auth: { kind: "basic", username: "user", password: "basic-password", value: "public-auth" } }, { kind: "apiKey", value: "public-non-auth" }],
      },
    });

    const exported = scrubConnectionForPlaintextExport(source);

    expect(exported.external_config).toEqual({
      auth: { kind: "apiKey", header: "X-Api-Key", value: "" },
      value: "public-root",
      nested: [{ auth: { kind: "apiKey", header: "Authorization", value: "" } }, { auth: { kind: "basic", username: "user", password: "", value: "public-auth" } }, { kind: "apiKey", value: "public-non-auth" }],
    });
    expect(source.external_config).toMatchObject({ auth: { value: "api-key-secret" } });
    expect(JSON.stringify(exported)).not.toContain("api-key-secret");
    expect(JSON.stringify(exported)).not.toContain("nested-api-key");
    expect(JSON.stringify(exported)).not.toContain("basic-password");
  });

  it("parses legacy arrays and dbx-config payloads without inventing a layout", () => {
    expect(parseConnectionConfigObject([conn("a", "A")])).toEqual({ connections: [conn("a", "A")] });
    expect(parseConnectionConfigObject({ format: "dbx-config", connections: [conn("a", "A")] })).toEqual({ connections: [conn("a", "A")] });
  });

  it("remaps ordinary import IDs on collision and updates tunnel/layout references", () => {
    const imported = prepareConnectionConfigImport(
      {
        connections: [conn("same", "Imported", { transport_layers: [{ type: "ssh", id: "layer", host: "", port: 22, user: "", profile_id: "tp" }] })],
        tunnelProfiles: [{ ...tunnel1, id: "tp" }],
        layout: { groups: [], order: [{ type: "connection", id: "same" }] },
      },
      ["same"],
      ["tp"],
      (() => {
        let n = 0;
        return () => `new-${++n}`;
      })(),
    );
    expect(imported.connections[0].id).toBe("new-1");
    expect(imported.connections[0].transport_layers?.[0].profile_id).toBe("new-2");
    expect(imported.tunnelProfiles?.[0].id).toBe("new-2");
    expect(imported.layout?.order[0]).toEqual({ type: "connection", id: "new-1" });
  });

  it("selects a preview subset without mutating the original preview", () => {
    const preview = {
      connections: [conn("a", "A"), conn("b", "B"), conn("c", "C")],
      layout,
      tunnelProfiles: [tunnel1, tunnel2],
    };
    const selected = selectConnectionConfigBundle(preview, ["a", "c"]);
    expect(selected.connections.map((connection) => connection.id)).toEqual(["a", "c"]);
    expect(preview.connections).toHaveLength(3);
    expect(selected.layout?.order.some((entry) => entry.type === "connection" && entry.id === "d")).toBe(false);
  });
});

function savedSqlFile(id: string, connectionId: string, extras: Partial<SavedSqlFile> = {}): SavedSqlFile {
  return {
    id,
    connectionId,
    name: `${id}.sql`,
    database: "db",
    sql: `SELECT '${id}'`,
    createdAt: "2026-01-01T00:00:00.000Z",
    updatedAt: "2026-01-01T00:00:00.000Z",
    ...extras,
  };
}

function savedSqlFolder(id: string, connectionId: string, extras: Partial<SavedSqlFolder> = {}): SavedSqlFolder {
  return {
    id,
    connectionId,
    name: id,
    createdAt: "2026-01-01T00:00:00.000Z",
    updatedAt: "2026-01-01T00:00:00.000Z",
    ...extras,
  };
}

describe("connection export with saved SQL", () => {
  const library: SavedSqlLibrary = {
    folders: [
      savedSqlFolder("f-a", "a"),
      savedSqlFolder("f-b", "b"),
      savedSqlFolder("f-a-child", "a", { parentFolderId: "f-a" }),
    ],
    files: [
      savedSqlFile("q-a", "a", { folderId: "f-a" }),
      savedSqlFile("q-b", "b", { folderId: "f-b" }),
      savedSqlFile("q-a-child", "a", { folderId: "f-a-child" }),
    ],
  };

  it("includes only saved SQL of selected connections in the bundle", () => {
    const bundle = buildConnectionConfigBundle([conn("a", "A"), conn("b", "B")], null, [], ["a"], library);
    expect(bundle.savedSql?.files.map((file) => file.id)).toEqual(["q-a", "q-a-child"]);
    expect(bundle.savedSql?.folders.map((folder) => folder.id)).toEqual(["f-a", "f-a-child"]);
  });

  it("parses saved SQL back from a serialized bundle", () => {
    const bundle = buildConnectionConfigBundle([conn("a", "A"), conn("b", "B")], null, [], undefined, library);
    const parsed = parseConnectionConfigObject(JSON.parse(JSON.stringify(bundle)));
    expect(parsed.savedSql?.files).toHaveLength(3);
    expect(parsed.savedSql?.folders).toHaveLength(3);
  });

  it("ignores malformed saved SQL entries", () => {
    const parsed = parseConnectionConfigObject({
      connections: [conn("a", "A")],
      savedSql: {
        folders: [savedSqlFolder("ok", "a"), { id: "bad" }],
        files: [savedSqlFile("q-ok", "a"), { name: "no-id" }],
      },
    });
    expect(parsed.savedSql?.folders).toHaveLength(1);
    expect(parsed.savedSql?.files).toHaveLength(1);
  });

  it("remaps saved SQL connection IDs on import and mints new folder/file IDs", () => {
    const preview: ConnectionConfigBundle = {
      connections: [conn("a", "A"), conn("b", "B")],
      savedSql: library,
    };
    let n = 0;
    const createId = () => `new-${++n}`;
    const imported = prepareConnectionConfigImport(preview, [], [], createId);
    const newAId = imported.connections.find((c) => c.name === "A")!.id;
    const newBId = imported.connections.find((c) => c.name === "B")!.id;

    // New IDs are minted so nothing collides with the local library.
    expect(imported.savedSql?.files.every((file) => file.id.startsWith("new-"))).toBe(true);
    expect(imported.savedSql?.folders.every((folder) => folder.id.startsWith("new-"))).toBe(true);

    // Queries point at the freshly created connection IDs.
    const byId = new Map(imported.savedSql!.files.map((file) => [file.name, file]));
    expect(byId.get("q-a.sql")?.connectionId).toBe(newAId);
    expect(byId.get("q-b.sql")?.connectionId).toBe(newBId);

    // Folder parent/child references survive the remap.
    const child = imported.savedSql!.files.find((file) => file.name === "q-a-child.sql")!;
    const parentFolder = imported.savedSql!.folders.find((folder) => folder.name === "f-a")!;
    expect(child.folderId).not.toBe("f-a-child");
    const childFolder = imported.savedSql!.folders.find((folder) => folder.name === "f-a-child")!;
    expect(childFolder.parentFolderId).toBe(parentFolder.id);

    // Default-query flag is cleared to avoid per-connection uniqueness clashes.
    expect(imported.savedSql?.files.every((file) => !file.isDefaultQuery)).toBe(true);
  });

  it("skips saved SQL for deduplicated (already existing) connections", () => {
    const preview: ConnectionConfigBundle = {
      connections: [conn("a", "A")],
      savedSql: { folders: [], files: [savedSqlFile("q-a", "a")] },
    };
    let n = 0;
    const imported = prepareConnectionConfigImport(preview, [conn("existing", "A")], [], () => `new-${++n}`);
    expect(imported.connections).toHaveLength(0);
    expect(imported.savedSql?.files).toHaveLength(0);
  });
});
