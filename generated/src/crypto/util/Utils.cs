namespace Org.BouncyCastle.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using IBCObjectIdentifiers = Org.BouncyCastle.Asn1.BC.IBCObjectIdentifiers;
using CmceParameters = Org.BouncyCastle.Crypto.Parameters.CmceParameters;
using DerNull = Org.BouncyCastle.Asn1.DerNull;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using FrodoKemParameters = Org.BouncyCastle.Crypto.Parameters.FrodoKemParameters;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IIsoiecObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Iso.IIsoiecObjectIdentifiers;
using IOiwObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Oiw.IOiwObjectIdentifiers;
using MLDsaParameters = Org.BouncyCastle.Crypto.Parameters.MLDsaParameters;
using MLKemParameters = Org.BouncyCastle.Crypto.Parameters.MLKemParameters;
using INistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.INistObjectIdentifiers;
using NtruPlusParameters = Org.BouncyCastle.Pqc.Crypto.Ntruplus.NtruPlusParameters;
using Sha256Digest = Org.BouncyCastle.Crypto.Digests.Sha256Digest;
using Sha512Digest = Org.BouncyCastle.Crypto.Digests.Sha512Digest;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;
using SlhDsaParameters = Org.BouncyCastle.Crypto.Parameters.SlhDsaParameters;
using SnovaParameters = Org.BouncyCastle.Pqc.Crypto.Snova.SnovaParameters;

internal partial class Utils {
	internal static readonly AlgorithmIdentifier SPHINCS_SHA3_256;

	internal static readonly AlgorithmIdentifier SPHINCS_SHA512_256;

	internal static readonly Map<object, object> saberOids;

	internal static readonly Map<object, object> saberParams;

	internal static readonly Map<object, object> sphincsPlusOids;

	internal static readonly Map<object, object> sphincsPlusParams;

	internal static readonly Map<object, object> ntruOids;

	internal static readonly Map<object, object> ntruParams;

	internal static readonly Map<object, object> falconOids;

	internal static readonly Map<object, object> falconParams;

	internal static readonly Map<object, object> ntruprimeOids;

	internal static readonly Map<object, object> ntruprimeParams;

	internal static readonly Map<object, object> sntruprimeOids;

	internal static readonly Map<object, object> sntruprimeParams;

	internal static readonly Map<object, object> dilithiumOids;

	internal static readonly Map<object, object> dilithiumParams;

	internal static readonly Map<object, object> hqcOids;

	internal static readonly Map<object, object> hqcParams;

	internal static readonly Map<object, object> mlkemOids;

	internal static readonly Map<object, object> mlkemParams;

	internal static readonly Map<object, object> frodoKemOids;

	internal static readonly Map<object, object> frodoKemParams;

	internal static readonly Map<object, object> mldsaOids;

	internal static readonly Map<object, object> mldsaParams;

	internal static readonly Map<object, object> slhdsaOids;

	internal static readonly Map<object, object> slhdsaParams;

	internal static readonly Map<object, object> snovaOids;

	internal static readonly Map<object, object> snovaParams;

	internal static readonly Map<object, object> ntruPlusOids;

	internal static readonly Map<object, object> ntruPlusParams;

	// standardised Classic McEliece (ISO/IEC 18033-2 Clause 13) -- org.bouncycastle.crypto.params.CMCEParameters
	internal static readonly Map<object, object> cmceOids;

	internal static readonly Map<object, object> cmceParams;

	internal static DerObjectIdentifier SlhdsaOidLookup(SlhDsaParameters @params) {
		return (DerObjectIdentifier)slhdsaOids.Get(@params);
	}

	internal static SlhDsaParameters SlhdsaParamsLookup(DerObjectIdentifier oid) {
		return (SlhDsaParameters)slhdsaParams.Get(oid);
	}

	internal static IDigest GetDigest(DerObjectIdentifier oid) {
		if (oid.Equals(INistObjectIdentifiers.IdSha256)) {
			return new Sha256Digest();
		}
		if (oid.Equals(INistObjectIdentifiers.IdSha512)) {
			return new Sha512Digest();
		}
		if (oid.Equals(INistObjectIdentifiers.IdShake128)) {
			return new ShakeDigest(128);
		}
		if (oid.Equals(INistObjectIdentifiers.IdShake256)) {
			return new ShakeDigest(256);
		}
		throw new System.ArgumentException("unrecognized digest OID: " + oid);
	}

	public static AlgorithmIdentifier GetAlgorithmIdentifier(string digestName) {
		if (digestName.Equals("SHA-1")) {
			return new AlgorithmIdentifier(IOiwObjectIdentifiers.idSHA1, DerNull.Instance);
		}
		if (digestName.Equals("SHA-224")) {
			return new AlgorithmIdentifier(INistObjectIdentifiers.IdSha224);
		}
		if (digestName.Equals("SHA-256")) {
			return new AlgorithmIdentifier(INistObjectIdentifiers.IdSha256);
		}
		if (digestName.Equals("SHA-384")) {
			return new AlgorithmIdentifier(INistObjectIdentifiers.IdSha384);
		}
		if (digestName.Equals("SHA-512")) {
			return new AlgorithmIdentifier(INistObjectIdentifiers.IdSha512);
		}
		throw new System.ArgumentException("unrecognised digest algorithm: " + digestName);
	}

	public static string GetDigestName(DerObjectIdentifier digestOid) {
		if (digestOid.Equals(IOiwObjectIdentifiers.idSHA1)) {
			return "SHA-1";
		}
		if (digestOid.Equals(INistObjectIdentifiers.IdSha224)) {
			return "SHA-224";
		}
		if (digestOid.Equals(INistObjectIdentifiers.IdSha256)) {
			return "SHA-256";
		}
		if (digestOid.Equals(INistObjectIdentifiers.IdSha384)) {
			return "SHA-384";
		}
		if (digestOid.Equals(INistObjectIdentifiers.IdSha512)) {
			return "SHA-512";
		}
		throw new System.ArgumentException("unrecognised digest algorithm: " + digestOid);
	}

	internal static DerObjectIdentifier CmceOidLookup(CmceParameters @params) {
		return (DerObjectIdentifier)cmceOids.Get(@params);
	}

	internal static CmceParameters CmceParamsLookup(DerObjectIdentifier oid) {
		return (CmceParameters)cmceParams.Get(oid);
	}

	internal static DerObjectIdentifier MlkemOidLookup(MLKemParameters @params) {
		return (DerObjectIdentifier)mlkemOids.Get(@params);
	}

	internal static MLKemParameters MlkemParamsLookup(DerObjectIdentifier oid) {
		return (MLKemParameters)mlkemParams.Get(oid);
	}

	internal static DerObjectIdentifier FrodoKemOidLookup(FrodoKemParameters @params) {
		return (DerObjectIdentifier)frodoKemOids.Get(@params);
	}

	internal static FrodoKemParameters FrodoKemParamsLookup(DerObjectIdentifier oid) {
		return (FrodoKemParameters)frodoKemParams.Get(oid);
	}

	internal static DerObjectIdentifier MldsaOidLookup(MLDsaParameters @params) {
		return (DerObjectIdentifier)mldsaOids.Get(@params);
	}

	internal static MLDsaParameters MldsaParamsLookup(DerObjectIdentifier oid) {
		return (MLDsaParameters)mldsaParams.Get(oid);
	}

	internal static DerObjectIdentifier SnovaOidLookup(SnovaParameters @params) {
		return (DerObjectIdentifier)snovaOids.Get(@params);
	}

	internal static SnovaParameters SnovaParamsLookup(DerObjectIdentifier oid) {
		return (SnovaParameters)snovaParams.Get(oid);
	}

	internal static NtruPlusParameters NtruPlusParamsLookup(DerObjectIdentifier oid) {
		return (NtruPlusParameters)ntruPlusParams.Get(oid);
	}

	internal static DerObjectIdentifier NtruPlusOidLookup(NtruPlusParameters @params) {
		return (DerObjectIdentifier)ntruPlusOids.Get(@params);
	}

	internal static bool IsRaw(byte[] data) {
		// check well-formed first
		ByteArrayInputStream bIn = new ByteArrayInputStream(data);
		int tag = bIn.Read();
		int len = ReadLen(bIn);
		if (len != bIn.Available()) {
			return true;
		}
		return false;
	}

	internal static Asn1OctetString ParseOctetData(byte[] data) {
		// check well-formed first
		if (!IsRaw(data)) {
			if (data[0] == IBerTags.OctetString) {
				return Asn1OctetString.GetInstance(data);
			}
		}
		return null;
	}

	internal static Asn1OctetString ParseOctetString(Asn1OctetString octStr, int expectedLength) {
		byte[] data = octStr.GetOctets();
		//
		// it's the right length for a RAW encoding, just return it.
		//
		if (data.Length == expectedLength) {
			return octStr;
		}
		//
		// possible internal OCTET STRING, possibly long form with or without the internal OCTET STRING
		Asn1OctetString obj = ParseOctetData(data);
		if (obj != null) {
			return Asn1OctetString.GetInstance(obj);
		}
		return octStr;
	}

	internal static Asn1Object ParseData(byte[] data) {
		// check well-formed first
		if (!IsRaw(data)) {
			if (data[0] == (IBerTags.Sequence | IBerTags.Constructed)) {
				return Asn1Sequence.GetInstance(data);
			}
			if (data[0] == IBerTags.OctetString) {
				return Asn1OctetString.GetInstance(data);
			}
			if ((data[0] & 0xff) == IBerTags.Tagged) {
				return Asn1OctetString.GetInstance(Asn1TaggedObject.GetInstance(data), false);
			}
		}
		return null;
	}

	/// <summary>ASN.1 length reader.</summary>
	internal static int ReadLen(ByteArrayInputStream bIn) {
		int length = bIn.Read();
		if (length < 0) {
			return -1;
		}
		if (length != (length & 0x7f)) {
			int count = length & 0x7f;
			length = 0;
			while (count-- != 0) {
				length = (length << 8) + bIn.Read();
			}
		}
		return length;
	}

	static Utils() {
		SPHINCS_SHA3_256 = new AlgorithmIdentifier(INistObjectIdentifiers.IdSha3_256);
		SPHINCS_SHA512_256 = new AlgorithmIdentifier(INistObjectIdentifiers.IdSha512_256);
		saberOids = new HashMap<object, object>();
		saberParams = new HashMap<object, object>();
		sphincsPlusOids = new HashMap<object, object>();
		sphincsPlusParams = new HashMap<object, object>();
		ntruOids = new HashMap<object, object>();
		ntruParams = new HashMap<object, object>();
		falconOids = new HashMap<object, object>();
		falconParams = new HashMap<object, object>();
		ntruprimeOids = new HashMap<object, object>();
		ntruprimeParams = new HashMap<object, object>();
		sntruprimeOids = new HashMap<object, object>();
		sntruprimeParams = new HashMap<object, object>();
		dilithiumOids = new HashMap<object, object>();
		dilithiumParams = new HashMap<object, object>();
		hqcOids = new HashMap<object, object>();
		hqcParams = new HashMap<object, object>();
		mlkemOids = new HashMap<object, object>();
		mlkemParams = new HashMap<object, object>();
		frodoKemOids = new HashMap<object, object>();
		frodoKemParams = new HashMap<object, object>();
		mldsaOids = new HashMap<object, object>();
		mldsaParams = new HashMap<object, object>();
		slhdsaOids = new HashMap<object, object>();
		slhdsaParams = new HashMap<object, object>();
		snovaOids = new HashMap<object, object>();
		snovaParams = new HashMap<object, object>();
		ntruPlusOids = new HashMap<object, object>();
		ntruPlusParams = new HashMap<object, object>();
		cmceOids = new HashMap<object, object>();
		cmceParams = new HashMap<object, object>();
		{
			cmceOids.Put(CmceParameters.mceliece460896, IIsoiecObjectIdentifiers.mceliece460896);
			cmceOids.Put(CmceParameters.mceliece460896f, IIsoiecObjectIdentifiers.mceliece460896f);
			cmceOids.Put(CmceParameters.mceliece460896pc, IIsoiecObjectIdentifiers.mceliece460896pc);
			cmceOids.Put(CmceParameters.mceliece460896pcf, IIsoiecObjectIdentifiers.mceliece460896pcf);
			cmceOids.Put(CmceParameters.mceliece6688128, IIsoiecObjectIdentifiers.mceliece6688128);
			cmceOids.Put(CmceParameters.mceliece6688128f, IIsoiecObjectIdentifiers.mceliece6688128f);
			cmceOids.Put(CmceParameters.mceliece6688128pc, IIsoiecObjectIdentifiers.mceliece6688128pc);
			cmceOids.Put(CmceParameters.mceliece6688128pcf, IIsoiecObjectIdentifiers.mceliece6688128pcf);
			cmceOids.Put(CmceParameters.mceliece6960119, IIsoiecObjectIdentifiers.mceliece6960119);
			cmceOids.Put(CmceParameters.mceliece6960119f, IIsoiecObjectIdentifiers.mceliece6960119f);
			cmceOids.Put(CmceParameters.mceliece6960119pc, IIsoiecObjectIdentifiers.mceliece6960119pc);
			cmceOids.Put(CmceParameters.mceliece6960119pcf, IIsoiecObjectIdentifiers.mceliece6960119pcf);
			cmceOids.Put(CmceParameters.mceliece8192128, IIsoiecObjectIdentifiers.mceliece8192128);
			cmceOids.Put(CmceParameters.mceliece8192128f, IIsoiecObjectIdentifiers.mceliece8192128f);
			cmceOids.Put(CmceParameters.mceliece8192128pc, IIsoiecObjectIdentifiers.mceliece8192128pc);
			cmceOids.Put(CmceParameters.mceliece8192128pcf, IIsoiecObjectIdentifiers.mceliece8192128pcf);
			cmceParams.Put(IIsoiecObjectIdentifiers.mceliece460896, CmceParameters.mceliece460896);
			cmceParams.Put(IIsoiecObjectIdentifiers.mceliece460896f, CmceParameters.mceliece460896f);
			cmceParams.Put(IIsoiecObjectIdentifiers.mceliece460896pc, CmceParameters.mceliece460896pc);
			cmceParams.Put(IIsoiecObjectIdentifiers.mceliece460896pcf, CmceParameters.mceliece460896pcf);
			cmceParams.Put(IIsoiecObjectIdentifiers.mceliece6688128, CmceParameters.mceliece6688128);
			cmceParams.Put(IIsoiecObjectIdentifiers.mceliece6688128f, CmceParameters.mceliece6688128f);
			cmceParams.Put(IIsoiecObjectIdentifiers.mceliece6688128pc, CmceParameters.mceliece6688128pc);
			cmceParams.Put(IIsoiecObjectIdentifiers.mceliece6688128pcf, CmceParameters.mceliece6688128pcf);
			cmceParams.Put(IIsoiecObjectIdentifiers.mceliece6960119, CmceParameters.mceliece6960119);
			cmceParams.Put(IIsoiecObjectIdentifiers.mceliece6960119f, CmceParameters.mceliece6960119f);
			cmceParams.Put(IIsoiecObjectIdentifiers.mceliece6960119pc, CmceParameters.mceliece6960119pc);
			cmceParams.Put(IIsoiecObjectIdentifiers.mceliece6960119pcf, CmceParameters.mceliece6960119pcf);
			cmceParams.Put(IIsoiecObjectIdentifiers.mceliece8192128, CmceParameters.mceliece8192128);
			cmceParams.Put(IIsoiecObjectIdentifiers.mceliece8192128f, CmceParameters.mceliece8192128f);
			cmceParams.Put(IIsoiecObjectIdentifiers.mceliece8192128pc, CmceParameters.mceliece8192128pc);
			cmceParams.Put(IIsoiecObjectIdentifiers.mceliece8192128pcf, CmceParameters.mceliece8192128pcf);
			mlkemOids.Put(MLKemParameters.ml_kem_512, INistObjectIdentifiers.id_alg_ml_kem_512);
			mlkemOids.Put(MLKemParameters.ml_kem_768, INistObjectIdentifiers.id_alg_ml_kem_768);
			mlkemOids.Put(MLKemParameters.ml_kem_1024, INistObjectIdentifiers.id_alg_ml_kem_1024);
			mlkemParams.Put(INistObjectIdentifiers.id_alg_ml_kem_512, MLKemParameters.ml_kem_512);
			mlkemParams.Put(INistObjectIdentifiers.id_alg_ml_kem_768, MLKemParameters.ml_kem_768);
			mlkemParams.Put(INistObjectIdentifiers.id_alg_ml_kem_1024, MLKemParameters.ml_kem_1024);
			frodoKemOids.Put(FrodoKemParameters.frodokem976shake, IIsoiecObjectIdentifiers.frodokem976_shake);
			frodoKemOids.Put(FrodoKemParameters.frodokem1344shake, IIsoiecObjectIdentifiers.frodokem1344_shake);
			frodoKemOids.Put(FrodoKemParameters.efrodokem976shake, IIsoiecObjectIdentifiers.efrodokem976_shake);
			frodoKemOids.Put(FrodoKemParameters.efrodokem1344shake, IIsoiecObjectIdentifiers.efrodokem1344_shake);
			frodoKemOids.Put(FrodoKemParameters.frodokem976aes, IIsoiecObjectIdentifiers.frodokem976_aes);
			frodoKemOids.Put(FrodoKemParameters.frodokem1344aes, IIsoiecObjectIdentifiers.frodokem1344_aes);
			frodoKemOids.Put(FrodoKemParameters.efrodokem976aes, IIsoiecObjectIdentifiers.efrodokem976_aes);
			frodoKemOids.Put(FrodoKemParameters.efrodokem1344aes, IIsoiecObjectIdentifiers.efrodokem1344_aes);
			frodoKemParams.Put(IIsoiecObjectIdentifiers.frodokem976_shake, FrodoKemParameters.frodokem976shake);
			frodoKemParams.Put(IIsoiecObjectIdentifiers.frodokem1344_shake, FrodoKemParameters.frodokem1344shake);
			frodoKemParams.Put(IIsoiecObjectIdentifiers.efrodokem976_shake, FrodoKemParameters.efrodokem976shake);
			frodoKemParams.Put(IIsoiecObjectIdentifiers.efrodokem1344_shake, FrodoKemParameters.efrodokem1344shake);
			frodoKemParams.Put(IIsoiecObjectIdentifiers.frodokem976_aes, FrodoKemParameters.frodokem976aes);
			frodoKemParams.Put(IIsoiecObjectIdentifiers.frodokem1344_aes, FrodoKemParameters.frodokem1344aes);
			frodoKemParams.Put(IIsoiecObjectIdentifiers.efrodokem976_aes, FrodoKemParameters.efrodokem976aes);
			frodoKemParams.Put(IIsoiecObjectIdentifiers.efrodokem1344_aes, FrodoKemParameters.efrodokem1344aes);
			mldsaOids.Put(MLDsaParameters.ml_dsa_44, INistObjectIdentifiers.id_ml_dsa_44);
			mldsaOids.Put(MLDsaParameters.ml_dsa_65, INistObjectIdentifiers.id_ml_dsa_65);
			mldsaOids.Put(MLDsaParameters.ml_dsa_87, INistObjectIdentifiers.id_ml_dsa_87);
			mldsaOids.Put(MLDsaParameters.ml_dsa_44_with_sha512, INistObjectIdentifiers.id_hash_ml_dsa_44_with_sha512);
			mldsaOids.Put(MLDsaParameters.ml_dsa_65_with_sha512, INistObjectIdentifiers.id_hash_ml_dsa_65_with_sha512);
			mldsaOids.Put(MLDsaParameters.ml_dsa_87_with_sha512, INistObjectIdentifiers.id_hash_ml_dsa_87_with_sha512);
			mldsaParams.Put(INistObjectIdentifiers.id_ml_dsa_44, MLDsaParameters.ml_dsa_44);
			mldsaParams.Put(INistObjectIdentifiers.id_ml_dsa_65, MLDsaParameters.ml_dsa_65);
			mldsaParams.Put(INistObjectIdentifiers.id_ml_dsa_87, MLDsaParameters.ml_dsa_87);
			mldsaParams.Put(INistObjectIdentifiers.id_hash_ml_dsa_44_with_sha512, MLDsaParameters.ml_dsa_44_with_sha512);
			mldsaParams.Put(INistObjectIdentifiers.id_hash_ml_dsa_65_with_sha512, MLDsaParameters.ml_dsa_65_with_sha512);
			mldsaParams.Put(INistObjectIdentifiers.id_hash_ml_dsa_87_with_sha512, MLDsaParameters.ml_dsa_87_with_sha512);
			slhdsaOids.Put(SlhDsaParameters.slh_dsa_sha2_128s, INistObjectIdentifiers.id_slh_dsa_sha2_128s);
			slhdsaOids.Put(SlhDsaParameters.slh_dsa_sha2_128f, INistObjectIdentifiers.id_slh_dsa_sha2_128f);
			slhdsaOids.Put(SlhDsaParameters.slh_dsa_sha2_192s, INistObjectIdentifiers.id_slh_dsa_sha2_192s);
			slhdsaOids.Put(SlhDsaParameters.slh_dsa_sha2_192f, INistObjectIdentifiers.id_slh_dsa_sha2_192f);
			slhdsaOids.Put(SlhDsaParameters.slh_dsa_sha2_256s, INistObjectIdentifiers.id_slh_dsa_sha2_256s);
			slhdsaOids.Put(SlhDsaParameters.slh_dsa_sha2_256f, INistObjectIdentifiers.id_slh_dsa_sha2_256f);
			slhdsaOids.Put(SlhDsaParameters.slh_dsa_shake_128s, INistObjectIdentifiers.id_slh_dsa_shake_128s);
			slhdsaOids.Put(SlhDsaParameters.slh_dsa_shake_128f, INistObjectIdentifiers.id_slh_dsa_shake_128f);
			slhdsaOids.Put(SlhDsaParameters.slh_dsa_shake_192s, INistObjectIdentifiers.id_slh_dsa_shake_192s);
			slhdsaOids.Put(SlhDsaParameters.slh_dsa_shake_192f, INistObjectIdentifiers.id_slh_dsa_shake_192f);
			slhdsaOids.Put(SlhDsaParameters.slh_dsa_shake_256s, INistObjectIdentifiers.id_slh_dsa_shake_256s);
			slhdsaOids.Put(SlhDsaParameters.slh_dsa_shake_256f, INistObjectIdentifiers.id_slh_dsa_shake_256f);
			slhdsaOids.Put(SlhDsaParameters.slh_dsa_sha2_128s_with_sha256, INistObjectIdentifiers.id_hash_slh_dsa_sha2_128s_with_sha256);
			slhdsaOids.Put(SlhDsaParameters.slh_dsa_sha2_128f_with_sha256, INistObjectIdentifiers.id_hash_slh_dsa_sha2_128f_with_sha256);
			slhdsaOids.Put(SlhDsaParameters.slh_dsa_sha2_192s_with_sha512, INistObjectIdentifiers.id_hash_slh_dsa_sha2_192s_with_sha512);
			slhdsaOids.Put(SlhDsaParameters.slh_dsa_sha2_192f_with_sha512, INistObjectIdentifiers.id_hash_slh_dsa_sha2_192f_with_sha512);
			slhdsaOids.Put(SlhDsaParameters.slh_dsa_sha2_256s_with_sha512, INistObjectIdentifiers.id_hash_slh_dsa_sha2_256s_with_sha512);
			slhdsaOids.Put(SlhDsaParameters.slh_dsa_sha2_256f_with_sha512, INistObjectIdentifiers.id_hash_slh_dsa_sha2_256f_with_sha512);
			slhdsaOids.Put(SlhDsaParameters.slh_dsa_shake_128s_with_shake128, INistObjectIdentifiers.id_hash_slh_dsa_shake_128s_with_shake128);
			slhdsaOids.Put(SlhDsaParameters.slh_dsa_shake_128f_with_shake128, INistObjectIdentifiers.id_hash_slh_dsa_shake_128f_with_shake128);
			slhdsaOids.Put(SlhDsaParameters.slh_dsa_shake_192s_with_shake256, INistObjectIdentifiers.id_hash_slh_dsa_shake_192s_with_shake256);
			slhdsaOids.Put(SlhDsaParameters.slh_dsa_shake_192f_with_shake256, INistObjectIdentifiers.id_hash_slh_dsa_shake_192f_with_shake256);
			slhdsaOids.Put(SlhDsaParameters.slh_dsa_shake_256s_with_shake256, INistObjectIdentifiers.id_hash_slh_dsa_shake_256s_with_shake256);
			slhdsaOids.Put(SlhDsaParameters.slh_dsa_shake_256f_with_shake256, INistObjectIdentifiers.id_hash_slh_dsa_shake_256f_with_shake256);
			slhdsaParams.Put(INistObjectIdentifiers.id_slh_dsa_sha2_128s, SlhDsaParameters.slh_dsa_sha2_128s);
			slhdsaParams.Put(INistObjectIdentifiers.id_slh_dsa_sha2_128f, SlhDsaParameters.slh_dsa_sha2_128f);
			slhdsaParams.Put(INistObjectIdentifiers.id_slh_dsa_sha2_192s, SlhDsaParameters.slh_dsa_sha2_192s);
			slhdsaParams.Put(INistObjectIdentifiers.id_slh_dsa_sha2_192f, SlhDsaParameters.slh_dsa_sha2_192f);
			slhdsaParams.Put(INistObjectIdentifiers.id_slh_dsa_sha2_256s, SlhDsaParameters.slh_dsa_sha2_256s);
			slhdsaParams.Put(INistObjectIdentifiers.id_slh_dsa_sha2_256f, SlhDsaParameters.slh_dsa_sha2_256f);
			slhdsaParams.Put(INistObjectIdentifiers.id_slh_dsa_shake_128s, SlhDsaParameters.slh_dsa_shake_128s);
			slhdsaParams.Put(INistObjectIdentifiers.id_slh_dsa_shake_128f, SlhDsaParameters.slh_dsa_shake_128f);
			slhdsaParams.Put(INistObjectIdentifiers.id_slh_dsa_shake_192s, SlhDsaParameters.slh_dsa_shake_192s);
			slhdsaParams.Put(INistObjectIdentifiers.id_slh_dsa_shake_192f, SlhDsaParameters.slh_dsa_shake_192f);
			slhdsaParams.Put(INistObjectIdentifiers.id_slh_dsa_shake_256s, SlhDsaParameters.slh_dsa_shake_256s);
			slhdsaParams.Put(INistObjectIdentifiers.id_slh_dsa_shake_256f, SlhDsaParameters.slh_dsa_shake_256f);
			slhdsaParams.Put(INistObjectIdentifiers.id_hash_slh_dsa_sha2_128s_with_sha256, SlhDsaParameters.slh_dsa_sha2_128s_with_sha256);
			slhdsaParams.Put(INistObjectIdentifiers.id_hash_slh_dsa_sha2_128f_with_sha256, SlhDsaParameters.slh_dsa_sha2_128f_with_sha256);
			slhdsaParams.Put(INistObjectIdentifiers.id_hash_slh_dsa_sha2_192s_with_sha512, SlhDsaParameters.slh_dsa_sha2_192s_with_sha512);
			slhdsaParams.Put(INistObjectIdentifiers.id_hash_slh_dsa_sha2_192f_with_sha512, SlhDsaParameters.slh_dsa_sha2_192f_with_sha512);
			slhdsaParams.Put(INistObjectIdentifiers.id_hash_slh_dsa_sha2_256s_with_sha512, SlhDsaParameters.slh_dsa_sha2_256s_with_sha512);
			slhdsaParams.Put(INistObjectIdentifiers.id_hash_slh_dsa_sha2_256f_with_sha512, SlhDsaParameters.slh_dsa_sha2_256f_with_sha512);
			slhdsaParams.Put(INistObjectIdentifiers.id_hash_slh_dsa_shake_128s_with_shake128, SlhDsaParameters.slh_dsa_shake_128s_with_shake128);
			slhdsaParams.Put(INistObjectIdentifiers.id_hash_slh_dsa_shake_128f_with_shake128, SlhDsaParameters.slh_dsa_shake_128f_with_shake128);
			slhdsaParams.Put(INistObjectIdentifiers.id_hash_slh_dsa_shake_192s_with_shake256, SlhDsaParameters.slh_dsa_shake_192s_with_shake256);
			slhdsaParams.Put(INistObjectIdentifiers.id_hash_slh_dsa_shake_192f_with_shake256, SlhDsaParameters.slh_dsa_shake_192f_with_shake256);
			slhdsaParams.Put(INistObjectIdentifiers.id_hash_slh_dsa_shake_256s_with_shake256, SlhDsaParameters.slh_dsa_shake_256s_with_shake256);
			slhdsaParams.Put(INistObjectIdentifiers.id_hash_slh_dsa_shake_256f_with_shake256, SlhDsaParameters.slh_dsa_shake_256f_with_shake256);
			snovaOids.Put(SnovaParameters.SnovaIK, IBCObjectIdentifiers.snova_I_K);
			snovaOids.Put(SnovaParameters.SnovaIB, IBCObjectIdentifiers.snova_I_B);
			snovaOids.Put(SnovaParameters.SnovaIS, IBCObjectIdentifiers.snova_I_S);
			snovaOids.Put(SnovaParameters.SnovaIiiK, IBCObjectIdentifiers.snova_III_K);
			snovaOids.Put(SnovaParameters.SnovaIiiB, IBCObjectIdentifiers.snova_III_B);
			snovaOids.Put(SnovaParameters.SnovaIiiS, IBCObjectIdentifiers.snova_III_S);
			snovaOids.Put(SnovaParameters.SnovaVK, IBCObjectIdentifiers.snova_V_K);
			snovaOids.Put(SnovaParameters.SnovaVB, IBCObjectIdentifiers.snova_V_B);
			snovaOids.Put(SnovaParameters.SnovaVS, IBCObjectIdentifiers.snova_V_S);
			snovaOids.Put(SnovaParameters.SnovaIKAes, IBCObjectIdentifiers.snova_I_K_aes);
			snovaOids.Put(SnovaParameters.SnovaIBAes, IBCObjectIdentifiers.snova_I_B_aes);
			snovaOids.Put(SnovaParameters.SnovaISAes, IBCObjectIdentifiers.snova_I_S_aes);
			snovaOids.Put(SnovaParameters.SnovaIiiKAes, IBCObjectIdentifiers.snova_III_K_aes);
			snovaOids.Put(SnovaParameters.SnovaIiiBAes, IBCObjectIdentifiers.snova_III_B_aes);
			snovaOids.Put(SnovaParameters.SnovaIiiSAes, IBCObjectIdentifiers.snova_III_S_aes);
			snovaOids.Put(SnovaParameters.SnovaVKAes, IBCObjectIdentifiers.snova_V_K_aes);
			snovaOids.Put(SnovaParameters.SnovaVBAes, IBCObjectIdentifiers.snova_V_B_aes);
			snovaOids.Put(SnovaParameters.SnovaVSAes, IBCObjectIdentifiers.snova_V_S_aes);
			snovaParams.Put(IBCObjectIdentifiers.snova_I_K, SnovaParameters.SnovaIK);
			snovaParams.Put(IBCObjectIdentifiers.snova_I_B, SnovaParameters.SnovaIB);
			snovaParams.Put(IBCObjectIdentifiers.snova_I_S, SnovaParameters.SnovaIS);
			snovaParams.Put(IBCObjectIdentifiers.snova_III_K, SnovaParameters.SnovaIiiK);
			snovaParams.Put(IBCObjectIdentifiers.snova_III_B, SnovaParameters.SnovaIiiB);
			snovaParams.Put(IBCObjectIdentifiers.snova_III_S, SnovaParameters.SnovaIiiS);
			snovaParams.Put(IBCObjectIdentifiers.snova_V_K, SnovaParameters.SnovaVK);
			snovaParams.Put(IBCObjectIdentifiers.snova_V_B, SnovaParameters.SnovaVB);
			snovaParams.Put(IBCObjectIdentifiers.snova_V_S, SnovaParameters.SnovaVS);
			snovaParams.Put(IBCObjectIdentifiers.snova_I_K_aes, SnovaParameters.SnovaIKAes);
			snovaParams.Put(IBCObjectIdentifiers.snova_I_B_aes, SnovaParameters.SnovaIBAes);
			snovaParams.Put(IBCObjectIdentifiers.snova_I_S_aes, SnovaParameters.SnovaISAes);
			snovaParams.Put(IBCObjectIdentifiers.snova_III_K_aes, SnovaParameters.SnovaIiiKAes);
			snovaParams.Put(IBCObjectIdentifiers.snova_III_B_aes, SnovaParameters.SnovaIiiBAes);
			snovaParams.Put(IBCObjectIdentifiers.snova_III_S_aes, SnovaParameters.SnovaIiiSAes);
			snovaParams.Put(IBCObjectIdentifiers.snova_V_K_aes, SnovaParameters.SnovaVKAes);
			snovaParams.Put(IBCObjectIdentifiers.snova_V_B_aes, SnovaParameters.SnovaVBAes);
			snovaParams.Put(IBCObjectIdentifiers.snova_V_S_aes, SnovaParameters.SnovaVSAes);
			ntruPlusParams.Put(IBCObjectIdentifiers.ntruplus768, NtruPlusParameters.ntruplus_kem_768);
			ntruPlusParams.Put(IBCObjectIdentifiers.ntruplus864, NtruPlusParameters.ntruplus_kem_864);
			ntruPlusParams.Put(IBCObjectIdentifiers.ntruplus1152, NtruPlusParameters.ntruplus_kem_1152);
			ntruPlusOids.Put(NtruPlusParameters.ntruplus_kem_768, IBCObjectIdentifiers.ntruplus768);
			ntruPlusOids.Put(NtruPlusParameters.ntruplus_kem_864, IBCObjectIdentifiers.ntruplus864);
			ntruPlusOids.Put(NtruPlusParameters.ntruplus_kem_1152, IBCObjectIdentifiers.ntruplus1152);
		}
	}
}
