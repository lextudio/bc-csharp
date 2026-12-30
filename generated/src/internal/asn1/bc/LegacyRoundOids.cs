namespace Org.BouncyCastle.Internal.Asn1.Bc;

using Org.BouncyCastle.Sharpen;
using BCObjectIdentifiers = Org.BouncyCastle.Asn1.BC.BCObjectIdentifiers;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/*
 * The OIDs Bouncy Castle 1.81 to 1.87 gave the NIST additional-signature parameter sets, before each
 * had the round of the version it identifies appended. Each maps to the identifier of the round it
 * named, and nothing is written under them. A key or signature under one of these is read as the
 * parameter set it names while that round is the one implemented. SNOVA is now at round 3, and no
 * round-2 SNOVA key is a round-3 one, so its legacy leaves still map to the round-2 identifiers, which
 * are no longer recognised: a key under either is refused. SQIsign's are not among them: they name
 * SQIsign v2, which v3 has replaced, so a key under one is not recognised.
 */
public partial class LegacyRoundOids {
	private static readonly Map<object, object> legacyToCurrent;

	private LegacyRoundOids() {
	}

	private static void Add(DerObjectIdentifier arc, int leafCount, string round) {
		for (int leaf = 1; leaf <= leafCount; leaf++) {
			DerObjectIdentifier legacy = arc.Branch(Integer.ToString(leaf));
			legacyToCurrent.Put(legacy, legacy.Branch(round));
		}
	}

	/*
	 * Return the current OID for a legacy one.
	 *
	 * @param oid the OID to look up.
	 * @return the current OID if oid is a legacy one, null otherwise.
	 */
	public static DerObjectIdentifier GetCurrent(DerObjectIdentifier oid) {
		return (DerObjectIdentifier)legacyToCurrent.Get(oid);
	}

	/*
	 * Return the current OID for oid if oid is a legacy one, otherwise oid itself.
	 *
	 * @param oid the OID to normalise.
	 * @return the OID to use for oid.
	 */
	public static DerObjectIdentifier Normalise(DerObjectIdentifier oid) {
		DerObjectIdentifier current = GetCurrent(oid);
		return current != null ? current : oid;
	}

	/*
	 * Return an iterator over the legacy OIDs.
	 *
	 * @return an iterator of ASN1ObjectIdentifier.
	 */
	public static Iterator<object> LegacyOids() {
		return legacyToCurrent.KeySet().Iterator();
	}

	static LegacyRoundOids() {
		legacyToCurrent = new HashMap<object, object>();
		{
			Add(BCObjectIdentifiers.snova, 44, "2");
			Add(BCObjectIdentifiers.faest, 12, "2");
			Add(BCObjectIdentifiers.mqom, 36, "2");
			Add(BCObjectIdentifiers.uov, 12, "2");
			Add(BCObjectIdentifiers.qruov, 12, "2");
			Add(BCObjectIdentifiers.sdith, 12, "1");
		}
	}
}
