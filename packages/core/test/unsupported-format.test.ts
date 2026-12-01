import { describe, expect, it } from "vitest"

import * as sdk from "../src/index"
import { BASE, CLIENT_ID, SECRET, createMockDrive } from "./mock-drive"

// Format handling only: no hybrid encryption or key material is added here.
const BLOB = "ub2." + "A".repeat(2300)
const SHARE_ID = "00000000-0000-4000-8000-000000000001"

function unsupported(error: unknown) {
  expect(error).toBeInstanceOf(sdk.UntraceError)
  expect(error).toMatchObject({
    name: "UntraceUnsupportedFormatError",
    code: "unsupported_format",
    status: 0,
    retryable: false,
    format: "ub2",
    message: "untrace: this SDK cannot open ub2 sealed keys; open the share in Drive",
  })
  expect(String(error)).not.toContain(BLOB)
  expect((error as sdk.UntraceError).body).toEqual({})
  // The concrete error is exported by the package as well as catchable by code.
  const ErrorType = Reflect.get(sdk, "UntraceUnsupportedFormatError")
  expect(ErrorType).toBeTypeOf("function")
  expect(error).toBeInstanceOf(ErrorType)
}

function setup() {
  const drive = createMockDrive()
  const client = new sdk.UntraceClient({ clientId: CLIENT_ID, clientSecret: SECRET, baseUrl: BASE, fetch: drive.handler })
  return { drive, client }
}

describe("unsupported sealed-key format", () => {
  it.each([
    ["body", BLOB],
    ["prefix only", "ub2."],
    ["malformed body", "ub2.!not-base64"],
  ])("rejects the exact ub2. tag before decoding: %s", (_name, blob) => {
    let error: unknown
    try { sdk.openSealed(blob, new Uint8Array(32)) } catch (e) { error = e }
    unsupported(error)
  })

  it("keeps the typed refusal in shares.accept and sends no acceptance request", async () => {
    const { client, drive } = setup()
    const before = drive.requests.length
    const error = await client.shares.accept({ shareId: SHARE_ID, sealedKey: BLOB }, { shareSecretKey: new Uint8Array(32) }).catch((e) => e)
    unsupported(error)
    expect(drive.requests).toHaveLength(before)
  })

  it("keeps the typed refusal when a client file key uses ub2", async () => {
    const { client } = setup()
    unsupported(await client.openFileKey(BLOB).catch((e) => e))
  })

  it("keeps the typed refusal when a key path uses ub2", async () => {
    const { client } = setup()
    // Use this client's actual public key for the path's starting entry.
    const { fromBase64 } = await import("../src/encoding")
    const self = sdk.sealToPublicKey(new Uint8Array(32).fill(8), fromBase64(await client.boxPublicKey()))
    unsupported(await client.openResourceKey(self, [BLOB]).catch((e) => e))
  })

  it("does not claim another tag is ub2", () => {
    for (const blob of ["ub3.AAAA", "UB2.AAAA"]) {
      let error: unknown
      try { sdk.openSealed(blob, new Uint8Array(32)) } catch (e) { error = e }
      expect(error).not.toMatchObject({ name: "UntraceUnsupportedFormatError" })
    }
  })

  it("still accepts an independently opened resource key without opening the offered blob", async () => {
    const { client, drive } = setup()
    const folder = await drive.addFolder({ name: "shared folder" })
    const resourceKey = drive.folderKey(folder.folderId)!
    const share = drive.offerToMe("folder", folder.folderId, resourceKey, "viewer")
    const snapshot = resourceKey.slice()
    expect(await client.shares.accept({ ...share, sealedKey: BLOB }, { resourceKey })).toMatchObject({ role: "viewer" })
    expect(resourceKey).toEqual(snapshot)
  })
})
