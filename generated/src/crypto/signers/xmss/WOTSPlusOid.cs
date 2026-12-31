namespace Org.BouncyCastle.Crypto.Signers.Xmss;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// The WOTS+ parameter sets, keyed by the parameters that pick one: RFC 8391 sec. 5.2 and NIST
/// SP 800-208 sec. 5.
/// </summary>
internal sealed partial class WotsPlusOid : XmssOid {
	/// <summary>WOTS+ OID lookup table.</summary>
	private static readonly Map<string, WotsPlusOid> oidLookupTable;

	private WotsPlusOid(int oid, string stringRepresentation) : base(oid, stringRepresentation) {
	}

	/// <summary>Lookup OID.</summary>
	/// <param name="algorithmName">Algorithm name.</param>
	/// <param name="winternitzParameter">Winternitz parameter.</param>
	/// <returns>WOTS+ OID if parameters were found, null else.</returns>
	public static WotsPlusOid Lookup(string algorithmName, int digestSize, int winternitzParameter, int len) {
		if (algorithmName == null) {
			throw new System.ArgumentNullException(null, "algorithmName == null");
		}
		return oidLookupTable.Get(XmssOid.CreateKey(algorithmName, digestSize, winternitzParameter, len));
	}

	static WotsPlusOid() {
		{
			Map<string, WotsPlusOid> map = new HashMap<string, WotsPlusOid>();
			// RFC 8391
			map.Put(XmssOid.CreateKey("SHA-256", 32, 16, 67), new WotsPlusOid(0x01000001, "WOTSP_SHA2-256_W16"));
			map.Put(XmssOid.CreateKey("SHA-512", 64, 16, 131), new WotsPlusOid(0x02000002, "WOTSP_SHA2-512_W16"));
			map.Put(XmssOid.CreateKey("SHAKE128", 32, 16, 67), new WotsPlusOid(0x03000003, "WOTSP_SHAKE128_W16"));
			map.Put(XmssOid.CreateKey("SHAKE256", 64, 16, 131), new WotsPlusOid(0x04000004, "WOTSP_SHAKE256_W16"));
			// SP 800-208
			map.Put(XmssOid.CreateKey("SHA-256", 24, 16, 51), new WotsPlusOid(0x05000005, "WOTSP_SHA2-192_W16"));
			map.Put(XmssOid.CreateKey("SHAKE256-LEN", 32, 16, 67), new WotsPlusOid(0x06000006, "WOTSP_SHAKE256_256_W16"));
			map.Put(XmssOid.CreateKey("SHAKE256-LEN", 24, 16, 51), new WotsPlusOid(0x07000007, "WOTSP_SHAKE256_192_W16"));
			oidLookupTable = Collections.UnmodifiableMap(map);
		}
	}
}
