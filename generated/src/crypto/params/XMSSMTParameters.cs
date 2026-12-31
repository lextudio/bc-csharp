namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using Integers = Org.BouncyCastle.Utilities.Integers;
using INistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.INistObjectIdentifiers;
using XmssEngine = Org.BouncyCastle.Crypto.Signers.Xmss.XmssEngine;

/// <summary>XMSS^MT Parameters.</summary>
public sealed partial class XmssmtParameters : IPqcParameters {
	private static readonly Map<int?, XmssmtParameters> paramsLookupTable;

	/// <summary>
	/// The tallest hypertree whose leaves a long index can count. The per layer trees are bounded
	/// separately, and more tightly, by <see cref="XmssParameters.MaxHeight"/>.
	/// </summary>
	public const int MaxHeight = 62;

	private readonly int parameterSetOID;

	private readonly XmssParameters xmssParams;

	private readonly int height;

	private readonly int layers;

	/// <summary>XMSSMT constructor...</summary>
	/// <param name="height">Height of tree.</param>
	/// <param name="layers">Amount of layers.</param>
	/// <param name="digest">Digest to use.</param>
	public XmssmtParameters(int height, int layers, IDigest digest) : this(height, layers, XmssEngine.GetDigestOID(digest.AlgorithmName)) {
	}

	/// <summary>XMSSMT constructor...</summary>
	/// <param name="height">Height of tree.</param>
	/// <param name="layers">Amount of layers.</param>
	/// <param name="digestOID">Object identifier of digest to use.</param>
	public XmssmtParameters(int height, int layers, DerObjectIdentifier digestOID) : this(height, layers, digestOID, -1) {
	}

	/// <summary>XMSSMT constructor with explicit security parameter n.</summary>
	/// <param name="height">Height of tree.</param>
	/// <param name="layers">Amount of layers.</param>
	/// <param name="digestOID">Object identifier of digest to use.</param>
	/// <param name="n">Security parameter (digest output size in bytes), or -1 to derive from digest.</param>
	public XmssmtParameters(int height, int layers, DerObjectIdentifier digestOID, int n) {
		this.height = height;
		this.layers = layers;
		this.xmssParams = new XmssParameters(XmssTreeHeight(height, layers), digestOID, n);
		parameterSetOID = XmssEngine.LookupXMSSMTOid(TreeDigest, TreeDigestSize, WinternitzParameter, Len, Height, layers);
		/*
		 * if (oid == null) { throw new InvalidParameterException(); }
		 */
	}

	/// <summary>
	/// The same parameter set over a per-layer parameter set that is, or is not, legacy, for
	/// <c>withLegacy</c>.
	/// </summary>
	private XmssmtParameters(XmssmtParameters @params, XmssParameters xmssParams) {
		this.parameterSetOID = @params.parameterSetOID;
		this.xmssParams = xmssParams;
		this.height = @params.height;
		this.layers = @params.layers;
	}

	/// <summary>
	/// This parameter set as a stored key was generated under it; the XMSS^MT counterpart of
	/// <c>XMSSParameters.withLegacy(boolean)</c>, and package private for the reason given there.
	/// </summary>
	internal XmssmtParameters WithLegacy(bool legacy) {
		XmssParameters xmss = xmssParams.WithLegacy(legacy);
		return (xmss == xmssParams) ? this : new XmssmtParameters(this, xmss);
	}

	/// <summary>
	/// Whether these are the parameters of a key BC 1.87 and earlier generated, which derives its WOTS+
	/// private keys differently from SP 800-208 sec. 6.2. See
	/// <see cref="XmssParameters.HasLegacyKeyDerivation"/>, which this answers for every layer.
	/// </summary>
	/// <returns>true if these are the parameters of a key BC 1.87 and earlier generated.</returns>
	public bool HasLegacyKeyDerivation() {
		return xmssParams.HasLegacyKeyDerivation();
	}

	/// <summary>
	/// Whether this is an SP 800-208 n = 24 parameter set as BC 1.87 and earlier implemented it, with the
	/// toByte(x, 24) keyed hash prefix rather than SP 800-208's toByte(x, 4). See
	/// <see cref="XmssParameters.HasLegacyHashPrefix"/>, which this answers for every layer.
	/// </summary>
	/// <returns>true if this parameter set hashes with the legacy n = 24 prefix.</returns>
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
		if (height > MaxHeight) {
			throw new System.ArgumentException("totalHeight must be <= " + MaxHeight);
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

	/// <summary>Getter height.</summary>
	/// <value>XMSSMT height.</value>
	public int Height {
		get {
			return height;
		}
	}

	/// <summary>Getter layers.</summary>
	/// <value>XMSSMT layers.</value>
	public int Layers {
		get {
			return layers;
		}
	}

	public XmssParameters XMSSParameters {
		get {
			return xmssParams;
		}
	}

	public string TreeDigest {
		get {
			return xmssParams.TreeDigest;
		}
	}

	/// <summary>Getter digest size.</summary>
	/// <value>Digest size.</value>
	public int TreeDigestSize {
		get {
			return xmssParams.TreeDigestSize;
		}
	}

	/// <summary>
	/// Return the NIST security category of this parameter set, as for
	/// <see cref="XmssParameters.SecurityCategory"/>.
	/// </summary>
	public int SecurityCategory {
		get {
			return xmssParams.SecurityCategory;
		}
	}

	/// <summary>
	/// Return the classical security strength of this parameter set, as for
	/// <see cref="XmssParameters.ClassicalSecurityStrength"/>.
	/// </summary>
	public int ClassicalSecurityStrength {
		get {
			return xmssParams.ClassicalSecurityStrength;
		}
	}

	/// <summary>Return the tree digest OID.</summary>
	/// <value>OID for digest used to build the tree.</value>
	public DerObjectIdentifier TreeDigestOID {
		get {
			return xmssParams.TreeDigestOID;
		}
	}

	/// <summary>
	/// Return the RFC 8391 / SP 800-208 parameter-set identifier for this parameter set (the 4-octet
	/// value carried at the start of an RFC 9802 encoded key), or 0 if these parameters do not
	/// correspond to a standard set (for example a non-standard tree height).
	/// </summary>
	/// <value>the 4-octet parameter-set identifier, or 0 if none.</value>
	public int ParameterSetOID {
		get {
			return parameterSetOID;
		}
	}

	/// <summary>Getter Winternitz parameter.</summary>
	/// <value>Winternitz parameter.</value>
	public int WinternitzParameter {
		get {
			return xmssParams.WinternitzParameter;
		}
	}

	public int Len {
		get {
			return xmssParams.Len;
		}
	}

	public static XmssmtParameters LookupByOID(int oid) {
		return paramsLookupTable.Get(Integers.ValueOf(oid));
	}

	static XmssmtParameters() {
		{
			Map<int?, XmssmtParameters> pMap = new HashMap<int?, XmssmtParameters>();
			// RFC 8391
			pMap.Put(Integers.ValueOf(0x00000001), new XmssmtParameters(20, 2, INistObjectIdentifiers.IdSha256));
			pMap.Put(Integers.ValueOf(0x00000002), new XmssmtParameters(20, 4, INistObjectIdentifiers.IdSha256));
			pMap.Put(Integers.ValueOf(0x00000003), new XmssmtParameters(40, 2, INistObjectIdentifiers.IdSha256));
			pMap.Put(Integers.ValueOf(0x00000004), new XmssmtParameters(40, 4, INistObjectIdentifiers.IdSha256));
			pMap.Put(Integers.ValueOf(0x00000005), new XmssmtParameters(40, 8, INistObjectIdentifiers.IdSha256));
			pMap.Put(Integers.ValueOf(0x00000006), new XmssmtParameters(60, 3, INistObjectIdentifiers.IdSha256));
			pMap.Put(Integers.ValueOf(0x00000007), new XmssmtParameters(60, 6, INistObjectIdentifiers.IdSha256));
			pMap.Put(Integers.ValueOf(0x00000008), new XmssmtParameters(60, 12, INistObjectIdentifiers.IdSha256));
			pMap.Put(Integers.ValueOf(0x00000009), new XmssmtParameters(20, 2, INistObjectIdentifiers.IdSha512));
			pMap.Put(Integers.ValueOf(0x0000000a), new XmssmtParameters(20, 4, INistObjectIdentifiers.IdSha512));
			pMap.Put(Integers.ValueOf(0x0000000b), new XmssmtParameters(40, 2, INistObjectIdentifiers.IdSha512));
			pMap.Put(Integers.ValueOf(0x0000000c), new XmssmtParameters(40, 4, INistObjectIdentifiers.IdSha512));
			pMap.Put(Integers.ValueOf(0x0000000d), new XmssmtParameters(40, 8, INistObjectIdentifiers.IdSha512));
			pMap.Put(Integers.ValueOf(0x0000000e), new XmssmtParameters(60, 3, INistObjectIdentifiers.IdSha512));
			pMap.Put(Integers.ValueOf(0x0000000f), new XmssmtParameters(60, 6, INistObjectIdentifiers.IdSha512));
			pMap.Put(Integers.ValueOf(0x00000010), new XmssmtParameters(60, 12, INistObjectIdentifiers.IdSha512));
			pMap.Put(Integers.ValueOf(0x00000011), new XmssmtParameters(20, 2, INistObjectIdentifiers.IdShake128));
			pMap.Put(Integers.ValueOf(0x00000012), new XmssmtParameters(20, 4, INistObjectIdentifiers.IdShake128));
			pMap.Put(Integers.ValueOf(0x00000013), new XmssmtParameters(40, 2, INistObjectIdentifiers.IdShake128));
			pMap.Put(Integers.ValueOf(0x00000014), new XmssmtParameters(40, 4, INistObjectIdentifiers.IdShake128));
			pMap.Put(Integers.ValueOf(0x00000015), new XmssmtParameters(40, 8, INistObjectIdentifiers.IdShake128));
			pMap.Put(Integers.ValueOf(0x00000016), new XmssmtParameters(60, 3, INistObjectIdentifiers.IdShake128));
			pMap.Put(Integers.ValueOf(0x00000017), new XmssmtParameters(60, 6, INistObjectIdentifiers.IdShake128));
			pMap.Put(Integers.ValueOf(0x00000018), new XmssmtParameters(60, 12, INistObjectIdentifiers.IdShake128));
			pMap.Put(Integers.ValueOf(0x00000019), new XmssmtParameters(20, 2, INistObjectIdentifiers.IdShake256));
			pMap.Put(Integers.ValueOf(0x0000001a), new XmssmtParameters(20, 4, INistObjectIdentifiers.IdShake256));
			pMap.Put(Integers.ValueOf(0x0000001b), new XmssmtParameters(40, 2, INistObjectIdentifiers.IdShake256));
			pMap.Put(Integers.ValueOf(0x0000001c), new XmssmtParameters(40, 4, INistObjectIdentifiers.IdShake256));
			pMap.Put(Integers.ValueOf(0x0000001d), new XmssmtParameters(40, 8, INistObjectIdentifiers.IdShake256));
			pMap.Put(Integers.ValueOf(0x0000001e), new XmssmtParameters(60, 3, INistObjectIdentifiers.IdShake256));
			pMap.Put(Integers.ValueOf(0x0000001f), new XmssmtParameters(60, 6, INistObjectIdentifiers.IdShake256));
			pMap.Put(Integers.ValueOf(0x00000020), new XmssmtParameters(60, 12, INistObjectIdentifiers.IdShake256));
			// SP 800-208: SHA-256/192 (n=24)
			pMap.Put(Integers.ValueOf(0x00000021), new XmssmtParameters(20, 2, INistObjectIdentifiers.IdSha256, 24));
			pMap.Put(Integers.ValueOf(0x00000022), new XmssmtParameters(20, 4, INistObjectIdentifiers.IdSha256, 24));
			pMap.Put(Integers.ValueOf(0x00000023), new XmssmtParameters(40, 2, INistObjectIdentifiers.IdSha256, 24));
			pMap.Put(Integers.ValueOf(0x00000024), new XmssmtParameters(40, 4, INistObjectIdentifiers.IdSha256, 24));
			pMap.Put(Integers.ValueOf(0x00000025), new XmssmtParameters(40, 8, INistObjectIdentifiers.IdSha256, 24));
			pMap.Put(Integers.ValueOf(0x00000026), new XmssmtParameters(60, 3, INistObjectIdentifiers.IdSha256, 24));
			pMap.Put(Integers.ValueOf(0x00000027), new XmssmtParameters(60, 6, INistObjectIdentifiers.IdSha256, 24));
			pMap.Put(Integers.ValueOf(0x00000028), new XmssmtParameters(60, 12, INistObjectIdentifiers.IdSha256, 24));
			// SP 800-208: SHAKE256/256 (n=32)
			pMap.Put(Integers.ValueOf(0x00000029), new XmssmtParameters(20, 2, INistObjectIdentifiers.IdShake256Len, 32));
			pMap.Put(Integers.ValueOf(0x0000002a), new XmssmtParameters(20, 4, INistObjectIdentifiers.IdShake256Len, 32));
			pMap.Put(Integers.ValueOf(0x0000002b), new XmssmtParameters(40, 2, INistObjectIdentifiers.IdShake256Len, 32));
			pMap.Put(Integers.ValueOf(0x0000002c), new XmssmtParameters(40, 4, INistObjectIdentifiers.IdShake256Len, 32));
			pMap.Put(Integers.ValueOf(0x0000002d), new XmssmtParameters(40, 8, INistObjectIdentifiers.IdShake256Len, 32));
			pMap.Put(Integers.ValueOf(0x0000002e), new XmssmtParameters(60, 3, INistObjectIdentifiers.IdShake256Len, 32));
			pMap.Put(Integers.ValueOf(0x0000002f), new XmssmtParameters(60, 6, INistObjectIdentifiers.IdShake256Len, 32));
			pMap.Put(Integers.ValueOf(0x00000030), new XmssmtParameters(60, 12, INistObjectIdentifiers.IdShake256Len, 32));
			// SP 800-208: SHAKE256/192 (n=24)
			pMap.Put(Integers.ValueOf(0x00000031), new XmssmtParameters(20, 2, INistObjectIdentifiers.IdShake256Len, 24));
			pMap.Put(Integers.ValueOf(0x00000032), new XmssmtParameters(20, 4, INistObjectIdentifiers.IdShake256Len, 24));
			pMap.Put(Integers.ValueOf(0x00000033), new XmssmtParameters(40, 2, INistObjectIdentifiers.IdShake256Len, 24));
			pMap.Put(Integers.ValueOf(0x00000034), new XmssmtParameters(40, 4, INistObjectIdentifiers.IdShake256Len, 24));
			pMap.Put(Integers.ValueOf(0x00000035), new XmssmtParameters(40, 8, INistObjectIdentifiers.IdShake256Len, 24));
			pMap.Put(Integers.ValueOf(0x00000036), new XmssmtParameters(60, 3, INistObjectIdentifiers.IdShake256Len, 24));
			pMap.Put(Integers.ValueOf(0x00000037), new XmssmtParameters(60, 6, INistObjectIdentifiers.IdShake256Len, 24));
			pMap.Put(Integers.ValueOf(0x00000038), new XmssmtParameters(60, 12, INistObjectIdentifiers.IdShake256Len, 24));
			paramsLookupTable = Collections.UnmodifiableMap(pMap);
		}
	}
}
