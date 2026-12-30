namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using Integers = Org.BouncyCastle.Utilities.Integers;
using NistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.NistObjectIdentifiers;
using XmssEngine = Org.BouncyCastle.Crypto.Signers.Xmss.XmssEngine;

/*
 * XMSS^MT Parameters.
 */
public sealed partial class XmssmtParameters : IPqcParameters {
	private static readonly Map<int?, XmssmtParameters> paramsLookupTable;

	/*
	 * The tallest hypertree whose leaves a long index can count. The per layer trees are bounded
	 * separately, and more tightly, by {@link XMSSParameters#MAX_HEIGHT}.
	 */
	public const int MAX_HEIGHT = 62;

	private readonly int parameterSetOID;

	private readonly XmssParameters xmssParams;

	private readonly int height;

	private readonly int layers;

	/*
	 * XMSSMT constructor...
	 *
	 * @param height Height of tree.
	 * @param layers Amount of layers.
	 * @param digest Digest to use.
	 */
	public XmssmtParameters(int height, int layers, IDigest digest) : this(height, layers, XmssEngine.GetDigestOID(digest.AlgorithmName)) {
	}

	/*
	 * XMSSMT constructor...
	 *
	 * @param height Height of tree.
	 * @param layers Amount of layers.
	 * @param digestOID Object identifier of digest to use.
	 */
	public XmssmtParameters(int height, int layers, DerObjectIdentifier digestOID) : this(height, layers, digestOID, -1) {
	}

	/*
	 * XMSSMT constructor with explicit security parameter n.
	 *
	 * @param height    Height of tree.
	 * @param layers    Amount of layers.
	 * @param digestOID Object identifier of digest to use.
	 * @param n         Security parameter (digest output size in bytes), or -1 to derive from digest.
	 */
	public XmssmtParameters(int height, int layers, DerObjectIdentifier digestOID, int n) {
		this.height = height;
		this.layers = layers;
		this.xmssParams = new XmssParameters(XmssTreeHeight(height, layers), digestOID, n);
		parameterSetOID = XmssEngine.LookupXMSSMTOid(GetTreeDigest(), GetTreeDigestSize(), GetWinternitzParameter(), GetLen(), GetHeight(), layers);
		/*
		 * if (oid == null) { throw new InvalidParameterException(); }
		 */
	}

	/*
	 * The same parameter set over a per-layer parameter set that is, or is not, legacy, for
	 * {@link #withLegacy}.
	 */
	private XmssmtParameters(XmssmtParameters @params, XmssParameters xmssParams) {
		this.parameterSetOID = @params.parameterSetOID;
		this.xmssParams = xmssParams;
		this.height = @params.height;
		this.layers = @params.layers;
	}

	/*
	 * This parameter set as a stored key was generated under it; the XMSS^MT counterpart of
	 * {@link XMSSParameters#withLegacy(boolean)}, and package private for the reason given there.
	 */
	internal XmssmtParameters WithLegacy(bool legacy) {
		XmssParameters xmss = xmssParams.WithLegacy(legacy);
		return (xmss == xmssParams) ? this : new XmssmtParameters(this, xmss);
	}

	/*
	 * Whether these are the parameters of a key BC 1.87 and earlier generated, which derives its WOTS+
	 * private keys differently from SP 800-208 sec. 6.2. See
	 * {@link XMSSParameters#hasLegacyKeyDerivation()}, which this answers for every layer.
	 *
	 * @return true if these are the parameters of a key BC 1.87 and earlier generated.
	 */
	public bool HasLegacyKeyDerivation() {
		return xmssParams.HasLegacyKeyDerivation();
	}

	/*
	 * Whether this is an SP 800-208 n = 24 parameter set as BC 1.87 and earlier implemented it, with the
	 * toByte(x, 24) keyed hash prefix rather than SP 800-208's toByte(x, 4). See
	 * {@link XMSSParameters#hasLegacyHashPrefix()}, which this answers for every layer.
	 *
	 * @return true if this parameter set hashes with the legacy n = 24 prefix.
	 */
	public bool HasLegacyHashPrefix() {
		return xmssParams.HasLegacyHashPrefix();
	}

	private static int XmssTreeHeight(int height, int layers) {
		if (height < 2) {
			throw new System.ArgumentException("totalHeight must be > 1");
		}
		// the one time key index across the whole hypertree is a long, and isIndexValid() bounds
		// it by comparing against 1L << totalHeight, so a total height past this leaves that shift
		// negative or wrapped: every index reads as invalid at 63, and at 64 the maximum index
		// comes out as 0 - a key claiming 2^64 one time keys that in fact carries one
		if (height > MAX_HEIGHT) {
			throw new System.ArgumentException("totalHeight must be <= " + MAX_HEIGHT);
		}
		// layers is a divisor below, and a zero one is an ArithmeticException rather than a
		// report of the parameter that was wrong; a negative one divides to a negative height,
		// which is then complained about as a height
		if (layers < 1) {
			throw new System.ArgumentException("layers must be >= 1");
		}
		if (height % layers != 0) {
			throw new System.ArgumentException("layers must divide totalHeight without remainder");
		}
		if (height / layers == 1) {
			throw new System.ArgumentException("height / layers must be greater than 1");
		}
		return height / layers;
	}

	/*
	 * Getter height.
	 *
	 * @return XMSSMT height.
	 */
	public int GetHeight() {
		return height;
	}

	/*
	 * Getter layers.
	 *
	 * @return XMSSMT layers.
	 */
	public int GetLayers() {
		return layers;
	}

	public XmssParameters GetXMSSParameters() {
		return xmssParams;
	}

	public string GetTreeDigest() {
		return xmssParams.GetTreeDigest();
	}

	/*
	 * Getter digest size.
	 *
	 * @return Digest size.
	 */
	public int GetTreeDigestSize() {
		return xmssParams.GetTreeDigestSize();
	}

	/*
	 * Return the NIST security category of this parameter set, as for
	 * {@link XMSSParameters#getSecurityCategory()}.
	 */
	public int GetSecurityCategory() {
		return xmssParams.GetSecurityCategory();
	}

	/*
	 * Return the classical security strength of this parameter set, as for
	 * {@link XMSSParameters#getClassicalSecurityStrength()}.
	 */
	public int GetClassicalSecurityStrength() {
		return xmssParams.GetClassicalSecurityStrength();
	}

	/*
	 * Return the tree digest OID.
	 *
	 * @return OID for digest used to build the tree.
	 */
	public DerObjectIdentifier GetTreeDigestOID() {
		return xmssParams.GetTreeDigestOID();
	}

	/*
	 * Return the RFC 8391 / SP 800-208 parameter-set identifier for this parameter set (the 4-octet
	 * value carried at the start of an RFC 9802 encoded key), or 0 if these parameters do not
	 * correspond to a standard set (for example a non-standard tree height).
	 *
	 * @return the 4-octet parameter-set identifier, or 0 if none.
	 */
	public int GetParameterSetOID() {
		return parameterSetOID;
	}

	/*
	 * Getter Winternitz parameter.
	 *
	 * @return Winternitz parameter.
	 */
	public int GetWinternitzParameter() {
		return xmssParams.GetWinternitzParameter();
	}

	public int GetLen() {
		return xmssParams.GetLen();
	}

	public static XmssmtParameters LookupByOID(int oid) {
		return paramsLookupTable.Get(Integers.ValueOf(oid));
	}

	static XmssmtParameters() {
		{
			Map<int?, XmssmtParameters> pMap = new HashMap<int?, XmssmtParameters>();
			// RFC 8391
			pMap.Put(Integers.ValueOf(0x00000001), new XmssmtParameters(20, 2, NistObjectIdentifiers.IdSha256));
			pMap.Put(Integers.ValueOf(0x00000002), new XmssmtParameters(20, 4, NistObjectIdentifiers.IdSha256));
			pMap.Put(Integers.ValueOf(0x00000003), new XmssmtParameters(40, 2, NistObjectIdentifiers.IdSha256));
			pMap.Put(Integers.ValueOf(0x00000004), new XmssmtParameters(40, 4, NistObjectIdentifiers.IdSha256));
			pMap.Put(Integers.ValueOf(0x00000005), new XmssmtParameters(40, 8, NistObjectIdentifiers.IdSha256));
			pMap.Put(Integers.ValueOf(0x00000006), new XmssmtParameters(60, 3, NistObjectIdentifiers.IdSha256));
			pMap.Put(Integers.ValueOf(0x00000007), new XmssmtParameters(60, 6, NistObjectIdentifiers.IdSha256));
			pMap.Put(Integers.ValueOf(0x00000008), new XmssmtParameters(60, 12, NistObjectIdentifiers.IdSha256));
			pMap.Put(Integers.ValueOf(0x00000009), new XmssmtParameters(20, 2, NistObjectIdentifiers.IdSha512));
			pMap.Put(Integers.ValueOf(0x0000000a), new XmssmtParameters(20, 4, NistObjectIdentifiers.IdSha512));
			pMap.Put(Integers.ValueOf(0x0000000b), new XmssmtParameters(40, 2, NistObjectIdentifiers.IdSha512));
			pMap.Put(Integers.ValueOf(0x0000000c), new XmssmtParameters(40, 4, NistObjectIdentifiers.IdSha512));
			pMap.Put(Integers.ValueOf(0x0000000d), new XmssmtParameters(40, 8, NistObjectIdentifiers.IdSha512));
			pMap.Put(Integers.ValueOf(0x0000000e), new XmssmtParameters(60, 3, NistObjectIdentifiers.IdSha512));
			pMap.Put(Integers.ValueOf(0x0000000f), new XmssmtParameters(60, 6, NistObjectIdentifiers.IdSha512));
			pMap.Put(Integers.ValueOf(0x00000010), new XmssmtParameters(60, 12, NistObjectIdentifiers.IdSha512));
			pMap.Put(Integers.ValueOf(0x00000011), new XmssmtParameters(20, 2, NistObjectIdentifiers.IdShake128));
			pMap.Put(Integers.ValueOf(0x00000012), new XmssmtParameters(20, 4, NistObjectIdentifiers.IdShake128));
			pMap.Put(Integers.ValueOf(0x00000013), new XmssmtParameters(40, 2, NistObjectIdentifiers.IdShake128));
			pMap.Put(Integers.ValueOf(0x00000014), new XmssmtParameters(40, 4, NistObjectIdentifiers.IdShake128));
			pMap.Put(Integers.ValueOf(0x00000015), new XmssmtParameters(40, 8, NistObjectIdentifiers.IdShake128));
			pMap.Put(Integers.ValueOf(0x00000016), new XmssmtParameters(60, 3, NistObjectIdentifiers.IdShake128));
			pMap.Put(Integers.ValueOf(0x00000017), new XmssmtParameters(60, 6, NistObjectIdentifiers.IdShake128));
			pMap.Put(Integers.ValueOf(0x00000018), new XmssmtParameters(60, 12, NistObjectIdentifiers.IdShake128));
			pMap.Put(Integers.ValueOf(0x00000019), new XmssmtParameters(20, 2, NistObjectIdentifiers.IdShake256));
			pMap.Put(Integers.ValueOf(0x0000001a), new XmssmtParameters(20, 4, NistObjectIdentifiers.IdShake256));
			pMap.Put(Integers.ValueOf(0x0000001b), new XmssmtParameters(40, 2, NistObjectIdentifiers.IdShake256));
			pMap.Put(Integers.ValueOf(0x0000001c), new XmssmtParameters(40, 4, NistObjectIdentifiers.IdShake256));
			pMap.Put(Integers.ValueOf(0x0000001d), new XmssmtParameters(40, 8, NistObjectIdentifiers.IdShake256));
			pMap.Put(Integers.ValueOf(0x0000001e), new XmssmtParameters(60, 3, NistObjectIdentifiers.IdShake256));
			pMap.Put(Integers.ValueOf(0x0000001f), new XmssmtParameters(60, 6, NistObjectIdentifiers.IdShake256));
			pMap.Put(Integers.ValueOf(0x00000020), new XmssmtParameters(60, 12, NistObjectIdentifiers.IdShake256));
			// SP 800-208: SHA-256/192 (n=24)
			pMap.Put(Integers.ValueOf(0x00000021), new XmssmtParameters(20, 2, NistObjectIdentifiers.IdSha256, 24));
			pMap.Put(Integers.ValueOf(0x00000022), new XmssmtParameters(20, 4, NistObjectIdentifiers.IdSha256, 24));
			pMap.Put(Integers.ValueOf(0x00000023), new XmssmtParameters(40, 2, NistObjectIdentifiers.IdSha256, 24));
			pMap.Put(Integers.ValueOf(0x00000024), new XmssmtParameters(40, 4, NistObjectIdentifiers.IdSha256, 24));
			pMap.Put(Integers.ValueOf(0x00000025), new XmssmtParameters(40, 8, NistObjectIdentifiers.IdSha256, 24));
			pMap.Put(Integers.ValueOf(0x00000026), new XmssmtParameters(60, 3, NistObjectIdentifiers.IdSha256, 24));
			pMap.Put(Integers.ValueOf(0x00000027), new XmssmtParameters(60, 6, NistObjectIdentifiers.IdSha256, 24));
			pMap.Put(Integers.ValueOf(0x00000028), new XmssmtParameters(60, 12, NistObjectIdentifiers.IdSha256, 24));
			// SP 800-208: SHAKE256/256 (n=32)
			pMap.Put(Integers.ValueOf(0x00000029), new XmssmtParameters(20, 2, NistObjectIdentifiers.IdShake256Len, 32));
			pMap.Put(Integers.ValueOf(0x0000002a), new XmssmtParameters(20, 4, NistObjectIdentifiers.IdShake256Len, 32));
			pMap.Put(Integers.ValueOf(0x0000002b), new XmssmtParameters(40, 2, NistObjectIdentifiers.IdShake256Len, 32));
			pMap.Put(Integers.ValueOf(0x0000002c), new XmssmtParameters(40, 4, NistObjectIdentifiers.IdShake256Len, 32));
			pMap.Put(Integers.ValueOf(0x0000002d), new XmssmtParameters(40, 8, NistObjectIdentifiers.IdShake256Len, 32));
			pMap.Put(Integers.ValueOf(0x0000002e), new XmssmtParameters(60, 3, NistObjectIdentifiers.IdShake256Len, 32));
			pMap.Put(Integers.ValueOf(0x0000002f), new XmssmtParameters(60, 6, NistObjectIdentifiers.IdShake256Len, 32));
			pMap.Put(Integers.ValueOf(0x00000030), new XmssmtParameters(60, 12, NistObjectIdentifiers.IdShake256Len, 32));
			// SP 800-208: SHAKE256/192 (n=24)
			pMap.Put(Integers.ValueOf(0x00000031), new XmssmtParameters(20, 2, NistObjectIdentifiers.IdShake256Len, 24));
			pMap.Put(Integers.ValueOf(0x00000032), new XmssmtParameters(20, 4, NistObjectIdentifiers.IdShake256Len, 24));
			pMap.Put(Integers.ValueOf(0x00000033), new XmssmtParameters(40, 2, NistObjectIdentifiers.IdShake256Len, 24));
			pMap.Put(Integers.ValueOf(0x00000034), new XmssmtParameters(40, 4, NistObjectIdentifiers.IdShake256Len, 24));
			pMap.Put(Integers.ValueOf(0x00000035), new XmssmtParameters(40, 8, NistObjectIdentifiers.IdShake256Len, 24));
			pMap.Put(Integers.ValueOf(0x00000036), new XmssmtParameters(60, 3, NistObjectIdentifiers.IdShake256Len, 24));
			pMap.Put(Integers.ValueOf(0x00000037), new XmssmtParameters(60, 6, NistObjectIdentifiers.IdShake256Len, 24));
			pMap.Put(Integers.ValueOf(0x00000038), new XmssmtParameters(60, 12, NistObjectIdentifiers.IdShake256Len, 24));
			paramsLookupTable = Collections.UnmodifiableMap(pMap);
		}
	}
}
