namespace Org.BouncyCastle.Crypto.Signers.Xmss;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/// <summary>WOTS+ Parameters.</summary>
internal sealed partial class WotsPlusParameters {
	/// <summary>The message digest size.</summary>
	private readonly int digestSize;

	/// <summary>
	/// The number of n-byte string elements in a WOTS+ secret key, public key,
	/// and signature.
	/// </summary>
	private readonly int len;

	/// <summary>len1.</summary>
	private readonly int len1;

	/// <summary>len2.</summary>
	private readonly int len2;

	private readonly DerObjectIdentifier treeDigest;

	/// <summary>
	/// Whether these are the WOTS+ parameters of a key BC 1.87 and earlier generated, which differs from
	/// one generated since in two ways. Its WOTS+ private keys are PRF(PRF(SK_SEED, ADRS),
	/// toByte(i, 32)) rather than the PRFkeygen(SK_SEED, SEED || ADRS) of SP 800-208 sec. 6.2, for
	/// every n; and at n = 24 its keyed hash functions take a toByte(x, 24) prefix rather than the
	/// toByte(x, 4) of SP 800-208 sec. 5.2 and 5.4. Only the second affects verification.
	/// </summary>
	private readonly bool legacy;

	/// <summary>
	/// The n of the two SP 800-208 parameter set families, SHA-256/192 and SHAKE256/192, whose
	/// keyed hash functions are prefixed with a 4-byte toByte(x, 4) rather than the toByte(x, n) of
	/// every other parameter set (SP 800-208 sec. 5.2 and 5.4 against RFC 8391 sec. 5.1 and SP
	/// 800-208 sec. 5.1 and 5.3).
	/// </summary>
	internal const int SHORT_PREFIX_DIGEST_SIZE = 24;

	/// <summary>The length of that shorter prefix.</summary>
	private const int SHORT_PREFIX_SIZE = 4;

	/// <summary>
	/// The Winternitz parameter, fixed at 16 by RFC 8391 sec. 5. It is a constant rather than a
	/// field with a getter because no parameter set varies it: len1, len2 and the OID lookup below
	/// are derived from it here, and WOTSPlus reads it directly for the chain lengths and the
	/// base-w conversion.
	/// </summary>
	internal const int WINTERNITZ_PARAMETER = 16;

	/// <summary>Constructor...</summary>
	/// <param name="treeDigest">The digest used for WOTS+.</param>
	public WotsPlusParameters(DerObjectIdentifier treeDigest) : this(treeDigest, DigestUtil.GetDigest(treeDigest).GetDigestSize()) {
	}

	/// <summary>Constructor with explicit digest size (security parameter n).</summary>
	/// <param name="treeDigest">The digest used for WOTS+.</param>
	/// <param name="digestSize">The security parameter n in bytes.</param>
	public WotsPlusParameters(DerObjectIdentifier treeDigest, int digestSize) : this(treeDigest, digestSize, false) {
	}

	/// <summary>
	/// Constructor with explicit digest size, and the choice between these parameters as BC 1.87 and
	/// earlier implemented them and as SP 800-208 specifies them.
	/// </summary>
	/// <param name="treeDigest">The digest used for WOTS+.</param>
	/// <param name="digestSize">The security parameter n in bytes.</param>
	/// <param name="legacy">
	/// whether these are the WOTS+ parameters of a key BC 1.87 and earlier generated:
	///                   see <c>hasLegacyKeyDerivation()</c> and <c>hasShortHashPrefix()</c>.
	/// </param>
	internal WotsPlusParameters(DerObjectIdentifier treeDigest, int digestSize, bool legacy) {
		this.treeDigest = treeDigest;
		this.digestSize = digestSize;
		this.legacy = legacy;
		len1 = (int)JavaMath.Ceil((double)(8 * digestSize) / XmssUtil.Log2(WINTERNITZ_PARAMETER));
		len2 = (int)JavaMath.Floor(XmssUtil.Log2(len1 * (WINTERNITZ_PARAMETER - 1)) / XmssUtil.Log2(WINTERNITZ_PARAMETER)) + 1;
		len = len1 + len2;
		string algName = DigestUtil.GetDigestName(treeDigest);
		// The identifier this answers with is not kept - nothing anywhere reads a WOTS+ parameter
		// set identifier - but whether there is one at all is the only thing that rejects a
		// security parameter no XMSS parameter set defines. n arrives unexamined through the
		// public XMSSParameters(height, tree digest OID, n) and XMSSMTParameters(height, layers,
		// tree digest OID, n) constructors, and len1, len2 and len above are computed from
		// whatever it is, so a SHA-256 asked for at n = 17, or truncated to 64, is stopped here
		// and nowhere else.
		if (WotsPlusOid.Lookup(algName, digestSize, WINTERNITZ_PARAMETER, len) == null) {
			throw new System.ArgumentException("cannot find OID for digest algorithm: " + algName);
		}
	}

	/// <summary>Getter digestSize.</summary>
	/// <returns>digestSize.</returns>
	public int GetTreeDigestSize() {
		return digestSize;
	}

	/// <summary>Getter len.</summary>
	/// <returns>len.</returns>
	public int GetLen() {
		return len;
	}

	/// <summary>Getter len1.</summary>
	/// <returns>len1.</returns>
	public int GetLen1() {
		return len1;
	}

	/// <summary>Getter len2.</summary>
	/// <returns>len2.</returns>
	public int GetLen2() {
		return len2;
	}

	public DerObjectIdentifier GetTreeDigest() {
		return treeDigest;
	}

	/// <summary>
	/// The length of the toByte(x, len) prefix the keyed hash functions put ahead of their key: 4
	/// for the SP 800-208 n = 24 parameter sets, n for every other one - and n for an n = 24 one
	/// taking BC 1.87 and earlier's legacy prefix.
	/// </summary>
	internal int GetHashPrefixSize() {
		return HasShortHashPrefix() ? SHORT_PREFIX_SIZE : digestSize;
	}

	/// <summary>
	/// Whether the keyed hash functions take the 4-byte SP 800-208 n = 24 prefix: an n = 24 parameter
	/// set other than one of BC 1.87 and earlier's.
	/// </summary>
	internal bool HasShortHashPrefix() {
		return digestSize == SHORT_PREFIX_DIGEST_SIZE && !legacy;
	}

	/// <summary>
	/// Whether a WOTS+ private key is derived as BC 1.87 and earlier derived it, PRF(PRF(SK_SEED, ADRS),
	/// toByte(i, 32)), rather than as PRFkeygen(SK_SEED, SEED || ADRS) per SP 800-208 sec. 6.2. That
	/// is what a traversal state records, as its version, of the key it belongs to: the derivation
	/// is the one thing about a key that nothing in its public key or signatures says.
	/// </summary>
	internal bool HasLegacyKeyDerivation() {
		return legacy;
	}
}
