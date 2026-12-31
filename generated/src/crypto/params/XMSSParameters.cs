namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using Integers = Org.BouncyCastle.Utilities.Integers;
using INistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.INistObjectIdentifiers;
using Properties = Org.BouncyCastle.Utilities.Properties;
using XmssEngine = Org.BouncyCastle.Crypto.Signers.Xmss.XmssEngine;

/// <summary>XMSS Parameters.</summary>
public sealed partial class XmssParameters : IPqcParameters {
	private static readonly Map<int?, XmssParameters> paramsLookupTable;

	/// <summary>The Winternitz parameter, fixed at 16 by RFC 8391 sec. 5.</summary>
	private const int WINTERNITZ_PARAMETER = 16;

	/// <summary>
	/// The tallest tree whose leaves an int index can count. Shared with BDS.validate(), which
	/// refuses a traversal state outside it.
	/// </summary>
	public const int MaxHeight = 30;

	/// <summary>
	/// The n of the SP 800-208 SHA-256/192 and SHAKE256/192 sets, the only ones BC 1.87 and earlier
	/// prefixed differently from SP 800-208; see <see cref="XmssParameters.HasLegacyHashPrefix"/>.
	/// </summary>
	private const int LEGACY_PREFIX_DIGEST_SIZE = 24;

	private readonly int parameterSetOID;

	private readonly int height;

	private readonly int k;

	private readonly DerObjectIdentifier treeDigestOID;

	private readonly string treeDigest;

	private readonly int treeDigestSize;

	private readonly int len;

	private readonly bool legacy;

	/// <summary>XMSS Constructor...</summary>
	/// <param name="height">Height of tree.</param>
	/// <param name="treeDigest">Digest to use.</param>
	public XmssParameters(int height, IDigest treeDigest) : this(height, XmssEngine.GetDigestOID(treeDigest.AlgorithmName)) {
	}

	/// <summary>XMSS Constructor...</summary>
	/// <param name="height">Height of tree.</param>
	/// <param name="treeDigestOID">OID of digest to use.</param>
	public XmssParameters(int height, DerObjectIdentifier treeDigestOID) : this(height, treeDigestOID, -1) {
	}

	/// <summary>XMSS Constructor with explicit security parameter n.</summary>
	/// <param name="height">Height of tree.</param>
	/// <param name="treeDigestOID">OID of digest to use.</param>
	/// <param name="n">Security parameter (digest output size in bytes), or -1 to derive from digest.</param>
	public XmssParameters(int height, DerObjectIdentifier treeDigestOID, int n) {
		if (height < 2) {
			throw new System.ArgumentException("height must be >= 2");
		}
		// the one time key index, and the maximum index bounding it, are both ints, so a tree
		// taller than this cannot count its own leaves: (1 << height) - 1 wraps. It wraps to a
		// negative for a height 31 above a multiple of 32, which leaves the traversal state with
		// no leaves to build from and surfaces as an EmptyStackException out of key generation,
		// and to a smaller positive for most of the rest, which is worse - the key generated is a
		// shorter tree than the one asked for, with nothing to say so. BDS.validate() refuses a
		// state outside the same bound on the way back in.
		if (height > MaxHeight) {
			throw new System.ArgumentException("height must be <= " + MaxHeight);
		}
		if (treeDigestOID == null) {
			throw new System.ArgumentNullException(null, "digest == null");
		}
		this.height = height;
		this.k = DetermineMinK();
		this.treeDigest = XmssEngine.GetDigestName(treeDigestOID);
		this.treeDigestOID = treeDigestOID;
		this.treeDigestSize = (n > 0) ? n : XmssEngine.GetDigestSize(treeDigestOID);
		this.len = XmssEngine.GetWOTSPlusLen(treeDigestOID, this.treeDigestSize);
		this.parameterSetOID = XmssEngine.LookupXMSSOid(this.treeDigest, this.treeDigestSize, WINTERNITZ_PARAMETER, this.len, height);
		this.legacy = false;
		/*
		 * if (oid == null) { throw new InvalidParameterException(); }
		 */
	}

	/// <summary>
	/// The same parameter set as a key BC 1.87 and earlier generated used it, or not, for
	/// <c>withLegacy</c>.
	/// </summary>
	private XmssParameters(XmssParameters @params, bool legacy) {
		this.parameterSetOID = @params.parameterSetOID;
		this.height = @params.height;
		this.k = @params.k;
		this.treeDigestOID = @params.treeDigestOID;
		this.treeDigest = @params.treeDigest;
		this.treeDigestSize = @params.treeDigestSize;
		this.len = @params.len;
		this.legacy = legacy;
	}

	/// <summary>
	/// This parameter set as a stored key was generated under it: as BC 1.87 and earlier implemented it if
	/// <c>legacy</c> is set, as SP 800-208 specifies otherwise. Package private: the only legacy
	/// parameter sets are those of keys those releases wrote, which reach here through the private key
	/// classes beside this one when such a key is decoded, so that it goes on signing under the public
	/// key it was published with. A new key is never given one.
	/// </summary>
	internal XmssParameters WithLegacy(bool legacy) {
		return (legacy == this.legacy) ? this : new XmssParameters(this, legacy);
	}

	/// <summary>
	/// Whether these are the parameters of a key BC 1.87 and earlier generated, which derives its WOTS+
	/// private keys as PRF(PRF(SK_SEED, ADRS), toByte(i, 32)) rather than as the
	/// PRFkeygen(SK_SEED, SEED || ADRS) SP 800-208 sec. 6.2 requires. That derivation is the key
	/// holder's business alone - it shows in neither the public key nor a signature, and changes
	/// nothing about verification - but the key's tree was built from it, so a key decoded from those
	/// releases' encodings goes on using it. At n = 24 such a key also hashes with a legacy prefix:
	/// see <see cref="XmssParameters.HasLegacyHashPrefix"/>.
	/// </summary>
	/// <returns>true if these are the parameters of a key BC 1.87 and earlier generated.</returns>
	/// <remarks>
	/// A new key is always generated the SP 800-208 way (for the RFC 8391 parameter sets SP 800-208
	/// does not approve, with the same construction, as the XMSS reference implementation does), and
	/// <see cref="XmssParameters.LookupByOID"/> and the constructors always give parameters that are not legacy.
	/// </remarks>
	public bool HasLegacyKeyDerivation() {
		return legacy;
	}

	/// <summary>
	/// Whether this is an SP 800-208 n = 24 parameter set as BC 1.87 and earlier implemented it, its keyed
	/// hash functions F, H, H_msg and PRF prefixed with toByte(x, 24) rather than the toByte(x, 4)
	/// SP 800-208 sec. 5.2 and 5.4 specify. Signatures made that way do not verify under any other
	/// implementation, nor under this one by default.
	/// </summary>
	/// <returns>true if this parameter set hashes with the legacy n = 24 prefix.</returns>
	/// <remarks>
	/// <para>
	/// Only the parameters of a private key those releases wrote are legacy: decoding one keeps the
	/// hashing its tree was built with, so the key goes on signing under the public key it was
	/// published with. A new key is always generated with the SP 800-208 prefix, and
	/// <see cref="XmssParameters.LookupByOID"/> and the constructors always give the SP 800-208 form. To verify a
	/// legacy signature, see <see cref="Properties.XmssVerifyLegacyN24"/>.
	/// </para><para>
	/// Always false for a parameter set whose n is not 24, where the prefix has always been
	/// toByte(x, n) as RFC 8391 sec. 5.1 and SP 800-208 sec. 5.1 and 5.3 specify - though such a key
	/// can still be a legacy one in how it derives its WOTS+ private keys: see
	/// <see cref="XmssParameters.HasLegacyKeyDerivation"/>.
	/// </para>
	/// </remarks>
	public bool HasLegacyHashPrefix() {
		return legacy && treeDigestSize == LEGACY_PREFIX_DIGEST_SIZE;
	}

	private int DetermineMinK() {
		for (int k = 2; k <= height; k++) {
			if ((height - k) % 2 == 0) {
				return k;
			}
		}
		throw new System.InvalidOperationException("should never happen...");
	}

	/// <summary>Getter digest size.</summary>
	/// <value>Digest size.</value>
	public int TreeDigestSize {
		get {
			return treeDigestSize;
		}
	}

	/// <summary>
	/// Return the NIST security category of this parameter set: 3 for the SHA-256/192 and
	/// SHAKE256/192 sets (n = 24) and 5 for the SHA-256 and SHAKE256/256 sets (n = 32)
	/// (NIST IR 8547, Table 3, for the sets approved in SP 800-208). The RFC 8391 sets outside
	/// SP 800-208 carry no NIST categorisation and are given the figure their hash implies: 5 for
	/// SHA-512 and SHAKE256/512, and 1 for SHAKE128, whose security is capped at 128 bits whatever
	/// its output length.
	/// </summary>
	public int SecurityCategory {
		get {
			if (INistObjectIdentifiers.IdShake128.Equals(treeDigestOID)) {
				return 1;
			}
			return (treeDigestSize <= 24) ? 3 : 5;
		}
	}

	/// <summary>
	/// Return the classical security strength of this parameter set: 8 times the hash output
	/// length n, capped at 256 bits, or at 128 bits for SHAKE128 (NIST IR 8547, Table 3).
	/// </summary>
	public int ClassicalSecurityStrength {
		get {
			if (INistObjectIdentifiers.IdShake128.Equals(treeDigestOID)) {
				return JavaMath.Min(128, 8 * treeDigestSize);
			}
			return JavaMath.Min(256, 8 * treeDigestSize);
		}
	}

	/// <summary>Return the tree digest OID.</summary>
	/// <value>OID for digest used to build the tree.</value>
	public DerObjectIdentifier TreeDigestOID {
		get {
			return treeDigestOID;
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

	/// <summary>Getter height.</summary>
	/// <value>XMSS tree height.</value>
	public int Height {
		get {
			return height;
		}
	}

	public string TreeDigest {
		get {
			return treeDigest;
		}
	}

	public int Len {
		get {
			return len;
		}
	}

	/// <summary>Getter Winternitz parameter.</summary>
	/// <value>Winternitz parameter.</value>
	public int WinternitzParameter {
		get {
			return WINTERNITZ_PARAMETER;
		}
	}

	public int K {
		get {
			return k;
		}
	}

	public static XmssParameters LookupByOID(int oid) {
		return paramsLookupTable.Get(Integers.ValueOf(oid));
	}

	static XmssParameters() {
		{
			Map<int?, XmssParameters> pMap = new HashMap<int?, XmssParameters>();
			// RFC 8391
			pMap.Put(Integers.ValueOf(0x00000001), new XmssParameters(10, INistObjectIdentifiers.IdSha256));
			pMap.Put(Integers.ValueOf(0x00000002), new XmssParameters(16, INistObjectIdentifiers.IdSha256));
			pMap.Put(Integers.ValueOf(0x00000003), new XmssParameters(20, INistObjectIdentifiers.IdSha256));
			pMap.Put(Integers.ValueOf(0x00000004), new XmssParameters(10, INistObjectIdentifiers.IdSha512));
			pMap.Put(Integers.ValueOf(0x00000005), new XmssParameters(16, INistObjectIdentifiers.IdSha512));
			pMap.Put(Integers.ValueOf(0x00000006), new XmssParameters(20, INistObjectIdentifiers.IdSha512));
			pMap.Put(Integers.ValueOf(0x00000007), new XmssParameters(10, INistObjectIdentifiers.IdShake128));
			pMap.Put(Integers.ValueOf(0x00000008), new XmssParameters(16, INistObjectIdentifiers.IdShake128));
			pMap.Put(Integers.ValueOf(0x00000009), new XmssParameters(20, INistObjectIdentifiers.IdShake128));
			pMap.Put(Integers.ValueOf(0x0000000a), new XmssParameters(10, INistObjectIdentifiers.IdShake256));
			pMap.Put(Integers.ValueOf(0x0000000b), new XmssParameters(16, INistObjectIdentifiers.IdShake256));
			pMap.Put(Integers.ValueOf(0x0000000c), new XmssParameters(20, INistObjectIdentifiers.IdShake256));
			// SP 800-208: SHA-256/192 (n=24)
			pMap.Put(Integers.ValueOf(0x0000000d), new XmssParameters(10, INistObjectIdentifiers.IdSha256, 24));
			pMap.Put(Integers.ValueOf(0x0000000e), new XmssParameters(16, INistObjectIdentifiers.IdSha256, 24));
			pMap.Put(Integers.ValueOf(0x0000000f), new XmssParameters(20, INistObjectIdentifiers.IdSha256, 24));
			// SP 800-208: SHAKE256/256 (n=32)
			pMap.Put(Integers.ValueOf(0x00000010), new XmssParameters(10, INistObjectIdentifiers.IdShake256Len, 32));
			pMap.Put(Integers.ValueOf(0x00000011), new XmssParameters(16, INistObjectIdentifiers.IdShake256Len, 32));
			pMap.Put(Integers.ValueOf(0x00000012), new XmssParameters(20, INistObjectIdentifiers.IdShake256Len, 32));
			// SP 800-208: SHAKE256/192 (n=24)
			pMap.Put(Integers.ValueOf(0x00000013), new XmssParameters(10, INistObjectIdentifiers.IdShake256Len, 24));
			pMap.Put(Integers.ValueOf(0x00000014), new XmssParameters(16, INistObjectIdentifiers.IdShake256Len, 24));
			pMap.Put(Integers.ValueOf(0x00000015), new XmssParameters(20, INistObjectIdentifiers.IdShake256Len, 24));
			paramsLookupTable = Collections.UnmodifiableMap(pMap);
		}
	}
}
