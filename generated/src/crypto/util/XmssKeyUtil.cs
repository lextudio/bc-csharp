namespace Org.BouncyCastle.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Set = Org.BouncyCastle.Asn1.Asn1Set;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using Bds = Org.BouncyCastle.Crypto.Signers.Xmss.Bds;
using BdsStateMap = Org.BouncyCastle.Crypto.Signers.Xmss.BdsStateMap;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IIsaraObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Isara.IIsaraObjectIdentifiers;
using IIanaObjectIdentifiers = Org.BouncyCastle.Asn1.Iana.IIanaObjectIdentifiers;
using INistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.INistObjectIdentifiers;
using IPqcObjectIdentifiers = Org.BouncyCastle.Pqc.Asn1.IPqcObjectIdentifiers;
using PrivateKeyInfo = Org.BouncyCastle.Asn1.Pkcs.PrivateKeyInfo;
using SubjectPublicKeyInfo = Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo;
using XmssEngine = Org.BouncyCastle.Crypto.Signers.Xmss.XmssEngine;
using XmssKeyParameters = Org.BouncyCastle.Crypto.Parameters.XmssKeyParameters;
using XmssKeyParams = Org.BouncyCastle.Pqc.Asn1.XmssKeyParams;
using XmssParameters = Org.BouncyCastle.Crypto.Parameters.XmssParameters;
using XmssPrivateKey = Org.BouncyCastle.Pqc.Asn1.XmssPrivateKey;
using XmssPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.XmssPrivateKeyParameters;
using XmssPublicKey = Org.BouncyCastle.Pqc.Asn1.XmssPublicKey;
using XmssPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.XmssPublicKeyParameters;
using XmssmtKeyParams = Org.BouncyCastle.Pqc.Asn1.XmssmtKeyParams;
using XmssmtParameters = Org.BouncyCastle.Crypto.Parameters.XmssmtParameters;
using XmssmtPrivateKey = Org.BouncyCastle.Pqc.Asn1.XmssmtPrivateKey;
using XmssmtPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.XmssmtPrivateKeyParameters;
using XmssmtPublicKey = Org.BouncyCastle.Pqc.Asn1.XmssmtPublicKey;
using XmssmtPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.XmssmtPublicKeyParameters;

/// <summary>
/// The XMSS / XMSS^MT (RFC 8391, SP 800-208) half of the key factories in this package, held apart
/// from them so that the distributions which exclude XMSS - the jdk1.4 and jdk1.3 Ant builds - can
/// replace this one class rather than fork four factories. Every method answers null for a key or a
/// key info that is not XMSS / XMSS^MT, which is what lets the callers fall through to their own
/// unrecognised-algorithm handling; the jdk1.4 twin answers null unconditionally.
/// </summary>
/// <remarks>
/// Keep the jdk1.4 twin (core/src/main/jdk1.4) in step with this class: a method added
/// here and not there breaks the jdk1.4 and jdk1.3 Ant builds.
/// </remarks>
internal partial class XmssKeyUtil {
	private XmssKeyUtil() {
	}

	/// <summary>The SubjectPublicKeyInfo for an XMSS or XMSS^MT public key, or null if the key is neither.</summary>
	internal static SubjectPublicKeyInfo CreateSubjectPublicKeyInfo(AsymmetricKeyParameter publicKey) {
		if (publicKey is XmssPublicKeyParameters) {
			XmssPublicKeyParameters keyParams = (XmssPublicKeyParameters)publicKey;
			byte[] publicSeed = keyParams.GetPublicSeed();
			byte[] root = keyParams.GetRoot();
			byte[] keyEnc = keyParams.GetEncoded();
			if (keyEnc.Length > publicSeed.Length + root.Length) {
				// RFC 9802: raw RFC 8391 public key, no parameters, no ASN.1 wrapping.
				AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(IIanaObjectIdentifiers.id_alg_xmss_hashsig);
				return new SubjectPublicKeyInfo(algorithmIdentifier, keyEnc);
			}
			AlgorithmIdentifier algorithmIdentifier_1 = new AlgorithmIdentifier(IPqcObjectIdentifiers.xmss, new XmssKeyParams(keyParams.GetParameters().Height, LookupTreeAlgID(keyParams.TreeDigest)));
			return new SubjectPublicKeyInfo(algorithmIdentifier_1, new XmssPublicKey(publicSeed, root));
		}
		if (publicKey is XmssmtPublicKeyParameters) {
			XmssmtPublicKeyParameters keyParams = (XmssmtPublicKeyParameters)publicKey;
			byte[] publicSeed = keyParams.GetPublicSeed();
			byte[] root = keyParams.GetRoot();
			byte[] keyEnc = keyParams.GetEncoded();
			if (keyEnc.Length > publicSeed.Length + root.Length) {
				// RFC 9802: raw RFC 8391 public key, no parameters, no ASN.1 wrapping.
				AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(IIanaObjectIdentifiers.id_alg_xmssmt_hashsig);
				return new SubjectPublicKeyInfo(algorithmIdentifier, keyEnc);
			}
			AlgorithmIdentifier algorithmIdentifier_1 = new AlgorithmIdentifier(IPqcObjectIdentifiers.xmss_mt, new XmssmtKeyParams(keyParams.GetParameters().GetHeight(), keyParams.GetParameters().Layers, LookupTreeAlgID(keyParams.GetTreeDigest())));
			return new SubjectPublicKeyInfo(algorithmIdentifier_1, new XmssmtPublicKey(publicSeed, root));
		}
		return null;
	}

	/// <summary>The PrivateKeyInfo for an XMSS or XMSS^MT private key, or null if the key is neither.</summary>
	internal static PrivateKeyInfo CreatePrivateKeyInfo(AsymmetricKeyParameter privateKey, Asn1Set attributes) {
		if (privateKey is XmssPrivateKeyParameters) {
			XmssPrivateKeyParameters keyParams = (XmssPrivateKeyParameters)privateKey;
			XmssParameters @params = keyParams.GetParameters();
			if (@params.ParameterSetOID != 0) {
				// Encode any standard (RFC 8391 / SP 800-208) parameter set in the RFC 9802 form
				// (id-alg-xmss-hashsig), matching the SubjectPublicKeyInfo the public half produces,
				// so the private and public keys of a keypair share one algorithm OID. The 4-octet
				// parameter-set OID is carried ahead of the raw key so createPrivateKey() can recover
				// the full parameter set (including n) - the legacy XMSSKeyParams (height + tree-digest
				// OID only) cannot represent the SP 800-208 sets. A non-standard tree height has no
				// parameter-set OID (0) and falls through to the legacy PQCObjectIdentifiers.xmss form.
				byte[] keyEnc = Arrays.Concatenate(Pack.IntToBigEndian(@params.ParameterSetOID), keyParams.GetEncoded());
				AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(IIanaObjectIdentifiers.id_alg_xmss_hashsig);
				return new PrivateKeyInfo(algorithmIdentifier, new DerOctetString(keyEnc), attributes);
			}
			AlgorithmIdentifier algorithmIdentifier_1 = new AlgorithmIdentifier(IPqcObjectIdentifiers.xmss, new XmssKeyParams(@params.Height, LookupTreeAlgID(keyParams.TreeDigest)));
			return new PrivateKeyInfo(algorithmIdentifier_1, XmssCreateKeyStructure(keyParams), attributes);
		}
		if (privateKey is XmssmtPrivateKeyParameters) {
			XmssmtPrivateKeyParameters keyParams = (XmssmtPrivateKeyParameters)privateKey;
			XmssmtParameters @params = keyParams.GetParameters();
			if (@params.GetParameterSetOID() != 0) {
				// See the XMSS branch above: any standard parameter set is encoded in the RFC 9802
				// form (id-alg-xmssmt-hashsig) with the 4-octet parameter-set OID ahead of the raw
				// key; a non-standard tree height falls through to PQCObjectIdentifiers.xmss_mt.
				byte[] keyEnc = Arrays.Concatenate(Pack.IntToBigEndian(@params.GetParameterSetOID()), keyParams.GetEncoded());
				AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(IIanaObjectIdentifiers.id_alg_xmssmt_hashsig);
				return new PrivateKeyInfo(algorithmIdentifier, new DerOctetString(keyEnc), attributes);
			}
			AlgorithmIdentifier algorithmIdentifier_1 = new AlgorithmIdentifier(IPqcObjectIdentifiers.xmss_mt, new XmssmtKeyParams(@params.GetHeight(), @params.Layers, LookupTreeAlgID(keyParams.GetTreeDigest())));
			return new PrivateKeyInfo(algorithmIdentifier_1, XmssmtCreateKeyStructure(keyParams), attributes);
		}
		return null;
	}

	/// <summary>
	/// The public key parameters for an XMSS or XMSS^MT SubjectPublicKeyInfo, or null when this
	/// distribution has no XMSS support. Only called for the six XMSS / XMSS^MT algorithm OIDs, so
	/// this never answers null in the base tree.
	/// </summary>
	internal static AsymmetricKeyParameter CreatePublicKey(SubjectPublicKeyInfo keyInfo) {
		DerObjectIdentifier algOID = keyInfo.Algorithm.Algorithm;
		if (algOID.Equals(IPqcObjectIdentifiers.xmss_mt) || algOID.Equals(IIsaraObjectIdentifiers.id_alg_xmssmt) || algOID.Equals(IIanaObjectIdentifiers.id_alg_xmssmt_hashsig)) {
			// Every step the encoding drives sits inside the try, the getInstance() calls included:
			// this method's contract is throws IOException, and a getInstance() left outside it
			// hands the caller an IllegalArgumentException from a key it merely tried to read.
			try {
				XmssmtKeyParams keyParams = XmssmtKeyParams.GetInstance(keyInfo.Algorithm.Parameters);
				if (keyParams != null) {
					DerObjectIdentifier treeDigest = keyParams.GetTreeDigest().Algorithm;
					XmssPublicKey xmssMtPublicKey = XmssPublicKey.GetInstance(keyInfo.ParsePublicKey());
					return (new XmssmtPublicKeyParameters.Builder(new XmssmtParameters(keyParams.GetHeight(), keyParams.Layers, GetDigest(treeDigest)))).WithPublicSeed(xmssMtPublicKey.GetPublicSeed()).WithRoot(xmssMtPublicKey.GetRoot()).Build();
				}
				// RFC 9802 carries the raw RFC 8391 key; the legacy draft form wrapped it in an OCTET STRING.
				byte[] keyEnc = RawPublicKey(keyInfo);
				if (keyEnc.Length < 4) {
					throw new System.IO.IOException("XMSS^MT public key data too short");
				}
				XmssmtParameters parameters = XmssmtParameters.LookupByOID(Pack.BigEndianToInt(keyEnc, 0));
				if (parameters == null) {
					throw new System.IO.IOException("unknown XMSS^MT public key OID: " + Pack.BigEndianToInt(keyEnc, 0));
				}
				return (new XmssmtPublicKeyParameters.Builder(parameters)).WithPublicKey(keyEnc).Build();
			}
			catch (System.ArgumentException e) {
				// the height and layer count are whatever the key's parameters said they were
				throw Exceptions.IoException("malformed XMSS^MT public key: " + e.Message, e);
			}
			catch (System.ArithmeticException e) {
				// a height or layer count too wide for the int it is read into: the key
				// parameters take both with ASN1Integer.intValueExact(), whose
				// ArithmeticException is a sibling of IllegalArgumentException rather than
				// a subclass, so it does not reach the block above
				throw Exceptions.IoException("malformed XMSS^MT public key: " + e.Message, e);
			}
		}
		if (algOID.Equals(IPqcObjectIdentifiers.xmss) || algOID.Equals(IIsaraObjectIdentifiers.id_alg_xmss) || algOID.Equals(IIanaObjectIdentifiers.id_alg_xmss_hashsig)) {
			// as in the XMSS^MT branch above: the whole decode is inside the try
			try {
				XmssKeyParams keyParams = XmssKeyParams.GetInstance(keyInfo.Algorithm.Parameters);
				if (keyParams != null) {
					DerObjectIdentifier treeDigest = keyParams.GetTreeDigest().Algorithm;
					XmssPublicKey xmssPublicKey = XmssPublicKey.GetInstance(keyInfo.ParsePublicKey());
					return (new XmssPublicKeyParameters.Builder(new XmssParameters(keyParams.Height, GetDigest(treeDigest)))).WithPublicSeed(xmssPublicKey.GetPublicSeed()).WithRoot(xmssPublicKey.GetRoot()).Build();
				}
				// RFC 9802 carries the raw RFC 8391 key; the legacy draft form wrapped it in an OCTET STRING.
				byte[] keyEnc = RawPublicKey(keyInfo);
				if (keyEnc.Length < 4) {
					throw new System.IO.IOException("XMSS public key data too short");
				}
				XmssParameters parameters = XmssParameters.LookupByOID(Pack.BigEndianToInt(keyEnc, 0));
				if (parameters == null) {
					throw new System.IO.IOException("unknown XMSS public key OID: " + Pack.BigEndianToInt(keyEnc, 0));
				}
				return (new XmssPublicKeyParameters.Builder(parameters)).WithPublicKey(keyEnc).Build();
			}
			catch (System.ArgumentException e) {
				// the height is whatever the key's parameters said it was
				throw Exceptions.IoException("malformed XMSS public key: " + e.Message, e);
			}
			catch (System.ArithmeticException e) {
				// a height or layer count too wide for the int it is read into: the key
				// parameters take both with ASN1Integer.intValueExact(), whose
				// ArithmeticException is a sibling of IllegalArgumentException rather than
				// a subclass, so it does not reach the block above
				throw Exceptions.IoException("malformed XMSS public key: " + e.Message, e);
			}
		}
		return null;
	}

	/// <summary>
	/// The private key parameters for an XMSS or XMSS^MT PrivateKeyInfo, or null when this
	/// distribution has no XMSS support.
	/// </summary>
	internal static AsymmetricKeyParameter CreatePrivateKey(PrivateKeyInfo keyInfo) {
		DerObjectIdentifier algOID = keyInfo.PrivateKeyAlgorithm.Algorithm;
		if (algOID.Equals(IPqcObjectIdentifiers.xmss) || algOID.Equals(IIsaraObjectIdentifiers.id_alg_xmss)) {
			// as in createPublicKey: the getInstance() calls belong inside the try, and so does the
			// parameters lookup that follows them - this OID form must carry XMSSKeyParams, and
			// reading the tree digest off an absent one is a NullPointerException past throws IOException
			try {
				XmssKeyParams keyParams = XmssKeyParams.GetInstance(keyInfo.PrivateKeyAlgorithm.Parameters);
				if (keyParams == null) {
					throw new System.IO.IOException("no parameters found in XMSS private key");
				}
				DerObjectIdentifier treeDigest = keyParams.GetTreeDigest().Algorithm;
				XmssPrivateKey xmssPrivateKey = XmssPrivateKey.GetInstance(keyInfo.ParsePrivateKey());
				XmssPrivateKeyParameters.Builder keyBuilder = (new XmssPrivateKeyParameters.Builder(new XmssParameters(keyParams.Height, GetDigest(treeDigest)))).WithIndex(xmssPrivateKey.GetIndex()).WithSecretKeySeed(xmssPrivateKey.GetSecretKeySeed()).WithSecretKeyPRF(xmssPrivateKey.GetSecretKeyPRF()).WithPublicSeed(xmssPrivateKey.PublicSeed).WithRoot(xmssPrivateKey.Root);
				if (xmssPrivateKey.GetVersion() != 0) {
					keyBuilder.WithMaxIndex(xmssPrivateKey.MaxIndex);
				}
				if (xmssPrivateKey.BdsState != null) {
					Bds bds = XmssEngine.GetBDSFromEncoding(xmssPrivateKey.BdsState, xmssPrivateKey.PublicSeed);
					keyBuilder.WithBDSState(bds.WithWOTSDigest(treeDigest));
				}
				return keyBuilder.Build();
			}
			catch (ClassNotFoundException e) {
				throw Exceptions.IoException("ClassNotFoundException processing BDS state: " + e.Message, e);
			}
			catch (System.ArgumentException e) {
				// the height is whatever the key's parameters said it was
				throw Exceptions.IoException("malformed XMSS private key: " + e.Message, e);
			}
			catch (System.InvalidOperationException e) {
				// the stored BDS state is whatever the key carried: BDS.validate() rejects one that
				// does not match its own tree, and build() rejects a key missing a seed
				throw Exceptions.IoException("malformed XMSS private key: " + e.Message, e);
			}
			catch (System.ArithmeticException e) {
				// a height or layer count too wide for the int it is read into: the key
				// parameters take both with ASN1Integer.intValueExact(), whose
				// ArithmeticException is a sibling of IllegalArgumentException rather than
				// a subclass, so it does not reach the block above
				throw Exceptions.IoException("malformed XMSS private key: " + e.Message, e);
			}
		}
		if (algOID.Equals(IPqcObjectIdentifiers.xmss_mt) || algOID.Equals(IIsaraObjectIdentifiers.id_alg_xmssmt)) {
			// as in the XMSS branch above
			try {
				XmssmtKeyParams keyParams = XmssmtKeyParams.GetInstance(keyInfo.PrivateKeyAlgorithm.Parameters);
				if (keyParams == null) {
					throw new System.IO.IOException("no parameters found in XMSS^MT private key");
				}
				DerObjectIdentifier treeDigest = keyParams.GetTreeDigest().Algorithm;
				XmssmtPrivateKey xmssMtPrivateKey = XmssmtPrivateKey.GetInstance(keyInfo.ParsePrivateKey());
				XmssmtPrivateKeyParameters.Builder keyBuilder = (new XmssmtPrivateKeyParameters.Builder(new XmssmtParameters(keyParams.GetHeight(), keyParams.Layers, GetDigest(treeDigest)))).WithIndex(xmssMtPrivateKey.GetIndex()).WithSecretKeySeed(xmssMtPrivateKey.GetSecretKeySeed()).WithSecretKeyPRF(xmssMtPrivateKey.GetSecretKeyPRF()).WithPublicSeed(xmssMtPrivateKey.GetPublicSeed()).WithRoot(xmssMtPrivateKey.GetRoot());
				if (xmssMtPrivateKey.GetVersion() != 0) {
					keyBuilder.WithMaxIndex(xmssMtPrivateKey.GetMaxIndex());
				}
				if (xmssMtPrivateKey.GetBdsState() != null) {
					BdsStateMap bdsState = XmssEngine.GetBDSStateMapFromEncoding(xmssMtPrivateKey.GetBdsState(), xmssMtPrivateKey.GetPublicSeed());
					keyBuilder.WithBDSState(bdsState.WithWOTSDigest(treeDigest));
				}
				return keyBuilder.Build();
			}
			catch (ClassNotFoundException e) {
				throw Exceptions.IoException("ClassNotFoundException processing BDS state: " + e.Message, e);
			}
			catch (System.ArgumentException e) {
				// the height and layer count are whatever the key's parameters said they were
				throw Exceptions.IoException("malformed XMSS^MT private key: " + e.Message, e);
			}
			catch (System.InvalidOperationException e) {
				// as in the XMSS branch: the stored per-layer BDS states are the key's own
				throw Exceptions.IoException("malformed XMSS^MT private key: " + e.Message, e);
			}
			catch (System.ArithmeticException e) {
				// a height or layer count too wide for the int it is read into: the key
				// parameters take both with ASN1Integer.intValueExact(), whose
				// ArithmeticException is a sibling of IllegalArgumentException rather than
				// a subclass, so it does not reach the block above
				throw Exceptions.IoException("malformed XMSS^MT private key: " + e.Message, e);
			}
		}
		if (algOID.Equals(IIanaObjectIdentifiers.id_alg_xmss_hashsig)) {
			// RFC 9802 form used for the SP 800-208 sets: the private key octets are the 4-octet
			// parameter-set OID followed by the raw XMSSPrivateKeyParameters encoding, recovered
			// via lookupByOID so the full parameter set (including n) is restored.
			try {
				byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePrivateKey()).GetOctets();
				if (keyEnc.Length < 4) {
					throw new System.IO.IOException("XMSS private key data too short");
				}
				int paramSet = Pack.BigEndianToInt(keyEnc, 0);
				XmssParameters xmssParams = XmssParameters.LookupByOID(paramSet);
				if (xmssParams == null) {
					throw new System.IO.IOException("unknown XMSS private key OID: " + paramSet);
				}
				return (new XmssPrivateKeyParameters.Builder(xmssParams)).WithPrivateKey(Arrays.CopyOfRange(keyEnc, 4, keyEnc.Length)).Build();
			}
			catch (System.ArgumentException e) {
				throw Exceptions.IoException("malformed XMSS private key: " + e.Message, e);
			}
		}
		if (algOID.Equals(IIanaObjectIdentifiers.id_alg_xmssmt_hashsig)) {
			try {
				byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePrivateKey()).GetOctets();
				if (keyEnc.Length < 4) {
					throw new System.IO.IOException("XMSS^MT private key data too short");
				}
				int paramSet = Pack.BigEndianToInt(keyEnc, 0);
				XmssmtParameters xmssmtParams = XmssmtParameters.LookupByOID(paramSet);
				if (xmssmtParams == null) {
					throw new System.IO.IOException("unknown XMSS^MT private key OID: " + paramSet);
				}
				return (new XmssmtPrivateKeyParameters.Builder(xmssmtParams)).WithPrivateKey(Arrays.CopyOfRange(keyEnc, 4, keyEnc.Length)).Build();
			}
			catch (System.ArgumentException e) {
				throw Exceptions.IoException("malformed XMSS^MT private key: " + e.Message, e);
			}
		}
		return null;
	}

	private static byte[] RawPublicKey(SubjectPublicKeyInfo keyInfo) {
		byte[] keyEnc = keyInfo.PublicKey.Octets;
		Asn1OctetString data = Utils.ParseOctetData(keyEnc);
		return (data != null) ? data.GetOctets() : keyEnc;
	}

	/// <summary>
	/// The tree digest for a tree-digest OID. Taken from the signer package rather than from Utils
	/// because the SP 800-208 SHAKE256/192 and SHAKE256/256 sets name id-shake256-len, which no
	/// other algorithm in this package uses - and taken from there rather than kept here so that
	/// the set of digests a key can be written and read under cannot drift from the set it can be
	/// generated and signed with.
	/// </summary>
	private static IDigest GetDigest(DerObjectIdentifier oid) {
		return XmssEngine.GetDigest(oid);
	}

	private static AlgorithmIdentifier LookupTreeAlgID(string treeDigest) {
		if (treeDigest.Equals(XmssKeyParameters.Sha256)) {
			return new AlgorithmIdentifier(INistObjectIdentifiers.IdSha256);
		}
		if (treeDigest.Equals(XmssKeyParameters.Sha512)) {
			return new AlgorithmIdentifier(INistObjectIdentifiers.IdSha512);
		}
		if (treeDigest.Equals(XmssKeyParameters.Shake128)) {
			return new AlgorithmIdentifier(INistObjectIdentifiers.IdShake128);
		}
		if (treeDigest.Equals(XmssKeyParameters.Shake256)) {
			return new AlgorithmIdentifier(INistObjectIdentifiers.IdShake256);
		}
		throw new System.ArgumentException("unknown tree digest: " + treeDigest);
	}

	/// <summary>The ASN.1 structure an XMSS private key is written as, from the key's own fields.</summary>
	/// <remarks>
	/// <para>
	/// It used to be built out of <c>keyParams.getEncoded()</c>: the whole key was serialized -
	/// the four n-byte fields, and the BDS traversal state with the SHA-256 checksum over it - and
	/// then that same array was taken apart again at computed offsets to recover the fields the key
	/// exposes directly. The state encoding is the only part of it the ASN.1 actually needs, and
	/// that is the only part built here now.
	/// </para><para>
	/// Under the key's monitor for the whole of it, which is what getEncoded() took for its half:
	/// the index, the maximum index and the traversal state are three records of one position, and
	/// reading them in three unsynchronized steps lets a signature land between two of them. That
	/// was already so - the maximum index was read after getEncoded() had returned, outside the
	/// monitor that produced the rest - and this closes it rather than repeating it three times
	/// over. Holding another object's monitor is what BDSStateMap's copy constructor does, and for
	/// the same reason.
	/// </para>
	/// </remarks>
	private static XmssPrivateKey XmssCreateKeyStructure(XmssPrivateKeyParameters keyParams) {
		int totalHeight = keyParams.GetParameters().Height;
		lock (keyParams) {
			Bds bdsState = keyParams.BDSState;
			int index = keyParams.Index;
			if (!XmssEngine.IsStoredIndexValid(totalHeight, index)) {
				throw new System.ArgumentException("index out of bounds");
			}
			byte[] publicSeed = keyParams.GetPublicSeed();
			byte[] bdsStateBinary = XmssEngine.GetEncodedBDSState(bdsState, publicSeed);
			int maxIndex = bdsState.MaxIndex;
			if (maxIndex != (1 << totalHeight) - 1) {
				return new XmssPrivateKey(index, keyParams.SecretKeySeed, keyParams.SecretKeyPRF, publicSeed, keyParams.GetRoot(), bdsStateBinary, maxIndex);
			}
			return new XmssPrivateKey(index, keyParams.SecretKeySeed, keyParams.SecretKeyPRF, publicSeed, keyParams.GetRoot(), bdsStateBinary);
		}
	}

	/// <summary>
	/// As <c>xmssCreateKeyStructure</c>, for XMSS^MT, and with one difference that is not merely
	/// the extra layers: the raw encoding this used to be built from writes the index into
	/// <c>ceil(height / 8)</c> bytes, and the largest index a key can hold is 2^height - the
	/// position an exhausted key sits at, one past its last leaf. At every height that is a
	/// multiple of eight that index does not fit, so the field was written truncated and read back
	/// as zero: an exhausted key was exported as a key at index 0 declaring a full tree of unused
	/// one-time keys. It could not sign - the traversal state it carried was the exhausted one, and
	/// the signer refuses that - but it was still a stored key saying the opposite of the truth
	/// about a one-time key's position, which RFC 8391 sec. 1.1 is about. The index is taken from
	/// the key here, and XMSSMTPrivateKey carries it as a long, so nothing narrows it.
	/// </summary>
	/// <remarks>
	/// validateIndex() is called for the reason toByteArray() calls it, this being the other place
	/// a key is written out: the index and the per-layer states are two records of one position,
	/// and one that disagrees with itself is refused on the way back in, so it is refused here
	/// rather than persisted.
	/// </remarks>
	private static XmssmtPrivateKey XmssmtCreateKeyStructure(XmssmtPrivateKeyParameters keyParams) {
		XmssmtParameters @params = keyParams.GetParameters();
		int totalHeight = @params.GetHeight();
		lock (keyParams) {
			BdsStateMap bdsState = keyParams.GetBDSState();
			long index = keyParams.GetIndex();
			if (!XmssEngine.IsStoredIndexValid(totalHeight, index)) {
				throw new System.ArgumentException("index out of bounds");
			}
			bdsState.ValidateIndex(@params, index);
			byte[] publicSeed = keyParams.GetPublicSeed();
			byte[] bdsStateBinary = XmssEngine.GetEncodedBDSState(bdsState, publicSeed);
			long maxIndex = bdsState.MaxIndex;
			if (maxIndex != (1L << totalHeight) - 1) {
				return new XmssmtPrivateKey(index, keyParams.GetSecretKeySeed(), keyParams.GetSecretKeyPRF(), publicSeed, keyParams.GetRoot(), bdsStateBinary, maxIndex);
			}
			return new XmssmtPrivateKey(index, keyParams.GetSecretKeySeed(), keyParams.GetSecretKeyPRF(), publicSeed, keyParams.GetRoot(), bdsStateBinary);
		}
	}
}
