namespace Org.BouncyCastle.Pqc.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using AIMerParameters = Org.BouncyCastle.Pqc.Crypto.Aimer.AIMerParameters;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using IBCObjectIdentifiers = Org.BouncyCastle.Asn1.BC.IBCObjectIdentifiers;
using BikeParameters = Org.BouncyCastle.Pqc.Crypto.Bike.BikeParameters;
using DerNull = Org.BouncyCastle.Asn1.DerNull;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DilithiumParameters = Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium.DilithiumParameters;
using FaestParameters = Org.BouncyCastle.Pqc.Crypto.Faest.FaestParameters;
using FalconParameters = Org.BouncyCastle.Pqc.Crypto.Falcon.FalconParameters;
using HaetaeParameters = Org.BouncyCastle.Pqc.Crypto.Haetae.HaetaeParameters;
using HawkParameters = Org.BouncyCastle.Pqc.Legacy.Hawk.HawkParameters;
using HqcParameters = Org.BouncyCastle.Pqc.Crypto.Hqc.HqcParameters;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IOiwObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Oiw.IOiwObjectIdentifiers;
using LegacyRoundOids = Org.BouncyCastle.Internal.Asn1.Bc.LegacyRoundOids;
using MayoParameters = Org.BouncyCastle.Pqc.Crypto.Mayo.MayoParameters;
using MqomParameters = Org.BouncyCastle.Pqc.Crypto.Mqom.MqomParameters;
using INistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.INistObjectIdentifiers;
using NtruLPRimeParameters = Org.BouncyCastle.Pqc.Crypto.NtruPrime.NtruLPRimeParameters;
using NtruParameters = Org.BouncyCastle.Pqc.Crypto.Ntru.NtruParameters;
using NtruPlusParameters = Org.BouncyCastle.Pqc.Crypto.Ntruplus.NtruPlusParameters;
using QruovParameters = Org.BouncyCastle.Pqc.Crypto.Qruov.QruovParameters;
using SDitHParameters = Org.BouncyCastle.Pqc.Crypto.Sdith.SDitHParameters;
using SNtruPrimeParameters = Org.BouncyCastle.Pqc.Crypto.NtruPrime.SNtruPrimeParameters;
using SQIsignParameters = Org.BouncyCastle.Pqc.Crypto.Sqisign.SQIsignParameters;
using SaberParameters = Org.BouncyCastle.Pqc.Crypto.Saber.SaberParameters;
using Sha256Digest = Org.BouncyCastle.Crypto.Digests.Sha256Digest;
using Sha512Digest = Org.BouncyCastle.Crypto.Digests.Sha512Digest;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;
using SmaugTParameters = Org.BouncyCastle.Pqc.Crypto.Smaugt.SmaugTParameters;
using SnovaParameters = Org.BouncyCastle.Pqc.Crypto.Snova.SnovaParameters;
using Sphincs256KeyParams = Org.BouncyCastle.Pqc.Asn1.Sphincs256KeyParams;
using SphincsKeyParameters = Org.BouncyCastle.Pqc.Crypto.Sphincs.SphincsKeyParameters;
using SphincsPlusParameters = Org.BouncyCastle.Pqc.Crypto.SphincsPlus.SphincsPlusParameters;
using UovParameters = Org.BouncyCastle.Pqc.Crypto.Uov.UovParameters;

internal partial class Utils {
	internal static readonly AlgorithmIdentifier SPHINCS_SHA3_256;

	internal static readonly AlgorithmIdentifier SPHINCS_SHA512_256;

	internal static readonly Map<object, object> saberOids;

	internal static readonly Map<object, object> saberParams;

	internal static readonly Map<object, object> sphincsPlusOids;

	internal static readonly Map<object, object> sphincsPlusParams;

	internal static readonly Map<object, object> sikeOids;

	internal static readonly Map<object, object> sikeParams;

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

	internal static readonly Map<object, object> bikeOids;

	internal static readonly Map<object, object> bikeParams;

	internal static readonly Map<object, object> hqcOids;

	internal static readonly Map<object, object> hqcParams;

	internal static readonly Map<object, object> mayoOids;

	internal static readonly Map<object, object> mayoParams;

	internal static readonly Map<object, object> snovaOids;

	internal static readonly Map<object, object> snovaParams;

	internal static readonly Map<object, object> ntruPlusOids;

	internal static readonly Map<object, object> ntruPlusParams;

	internal static readonly Map<object, object> aimerOids;

	internal static readonly Map<object, object> aimerParams;

	internal static readonly Map<object, object> smaugTOids;

	internal static readonly Map<object, object> smaugTParams;

	internal static readonly Map<object, object> faestOids;

	internal static readonly Map<object, object> faestParams;

	internal static readonly Map<object, object> qruovOids;

	internal static readonly Map<object, object> qruovParams;

	internal static readonly Map<object, object> sqisignOids;

	internal static readonly Map<object, object> sqisignParams;

	internal static readonly Map<object, object> haetaeOids;

	internal static readonly Map<object, object> haetaeParams;

	internal static readonly Map<object, object> hawkOids;

	internal static readonly Map<object, object> hawkParams;

	internal static readonly Map<object, object> sdithOids;

	internal static readonly Map<object, object> sdithParams;

	internal static readonly Map<object, object> mqomOids;

	internal static readonly Map<object, object> mqomParams;

	internal static readonly Map<object, object> uovOids;

	internal static readonly Map<object, object> uovParams;

	internal static AlgorithmIdentifier Sphincs256LookupTreeAlgID(string treeDigest) {
		if (treeDigest.Equals(SphincsKeyParameters.Sha3_256)) {
			return SPHINCS_SHA3_256;
		}
		else if (treeDigest.Equals(SphincsKeyParameters.Sha512_256)) {
			return SPHINCS_SHA512_256;
		}
		else {
			throw new System.ArgumentException("unknown tree digest: " + treeDigest);
		}
	}

	internal static string Sphincs256LookupTreeAlgName(Sphincs256KeyParams keyParams) {
		AlgorithmIdentifier treeDigest = keyParams.GetTreeDigest();
		if (treeDigest.Algorithm.Equals(SPHINCS_SHA3_256.Algorithm)) {
			return SphincsKeyParameters.Sha3_256;
		}
		else if (treeDigest.Algorithm.Equals(SPHINCS_SHA512_256.Algorithm)) {
			return SphincsKeyParameters.Sha512_256;
		}
		else {
			throw new System.ArgumentException("unknown tree digest: " + treeDigest.Algorithm);
		}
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
		if (oid.Equals(INistObjectIdentifiers.IdShake256Len)) {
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

	internal static DerObjectIdentifier SphincsPlusOidLookup(SphincsPlusParameters @params) {
		return (DerObjectIdentifier)sphincsPlusOids.Get(@params);
	}

	internal static SphincsPlusParameters SphincsPlusParamsLookup(DerObjectIdentifier oid) {
		return (SphincsPlusParameters)sphincsPlusParams.Get(oid);
	}

	internal static DerObjectIdentifier SaberOidLookup(SaberParameters @params) {
		return (DerObjectIdentifier)saberOids.Get(@params);
	}

	internal static SaberParameters SaberParamsLookup(DerObjectIdentifier oid) {
		return (SaberParameters)saberParams.Get(oid);
	}

	internal static DerObjectIdentifier FalconOidLookup(FalconParameters @params) {
		return (DerObjectIdentifier)falconOids.Get(@params);
	}

	internal static FalconParameters FalconParamsLookup(DerObjectIdentifier oid) {
		return (FalconParameters)falconParams.Get(oid);
	}

	internal static DerObjectIdentifier NtruOidLookup(NtruParameters @params) {
		return (DerObjectIdentifier)ntruOids.Get(@params);
	}

	internal static NtruParameters NtruParamsLookup(DerObjectIdentifier oid) {
		return (NtruParameters)ntruParams.Get(oid);
	}

	internal static DerObjectIdentifier NtrulprimeOidLookup(NtruLPRimeParameters @params) {
		return (DerObjectIdentifier)ntruprimeOids.Get(@params);
	}

	internal static NtruLPRimeParameters NtrulprimeParamsLookup(DerObjectIdentifier oid) {
		return (NtruLPRimeParameters)ntruprimeParams.Get(oid);
	}

	internal static DerObjectIdentifier SntruprimeOidLookup(SNtruPrimeParameters @params) {
		return (DerObjectIdentifier)sntruprimeOids.Get(@params);
	}

	internal static SNtruPrimeParameters SntruprimeParamsLookup(DerObjectIdentifier oid) {
		return (SNtruPrimeParameters)sntruprimeParams.Get(oid);
	}

	internal static DerObjectIdentifier DilithiumOidLookup(DilithiumParameters @params) {
		return (DerObjectIdentifier)dilithiumOids.Get(@params);
	}

	internal static DilithiumParameters DilithiumParamsLookup(DerObjectIdentifier oid) {
		return (DilithiumParameters)dilithiumParams.Get(oid);
	}

	internal static DerObjectIdentifier BikeOidLookup(BikeParameters @params) {
		return (DerObjectIdentifier)bikeOids.Get(@params);
	}

	internal static BikeParameters BikeParamsLookup(DerObjectIdentifier oid) {
		return (BikeParameters)bikeParams.Get(oid);
	}

	internal static DerObjectIdentifier HqcOidLookup(HqcParameters @params) {
		return (DerObjectIdentifier)hqcOids.Get(@params);
	}

	internal static HqcParameters HqcParamsLookup(DerObjectIdentifier oid) {
		return (HqcParameters)hqcParams.Get(oid);
	}

	internal static DerObjectIdentifier MayoOidLookup(MayoParameters @params) {
		return (DerObjectIdentifier)mayoOids.Get(@params);
	}

	internal static MayoParameters MayoParamsLookup(DerObjectIdentifier oid) {
		return (MayoParameters)mayoParams.Get(oid);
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

	internal static AIMerParameters AimerParamsLookup(DerObjectIdentifier oid) {
		return (AIMerParameters)aimerParams.Get(oid);
	}

	internal static DerObjectIdentifier AimerOidLookup(AIMerParameters @params) {
		return (DerObjectIdentifier)aimerOids.Get(@params);
	}

	public static DerObjectIdentifier HawkOidLookup(HawkParameters @params) {
		return (DerObjectIdentifier)hawkOids.Get(@params);
	}

	internal static HawkParameters HawkParamsLookup(DerObjectIdentifier oid) {
		return (HawkParameters)hawkParams.Get(oid);
	}

	internal static SmaugTParameters SmaugTParamsLookup(DerObjectIdentifier oid) {
		return (SmaugTParameters)smaugTParams.Get(oid);
	}

	internal static DerObjectIdentifier SmaugTOidLookup(SmaugTParameters @params) {
		return (DerObjectIdentifier)smaugTOids.Get(@params);
	}

	internal static DerObjectIdentifier FaestOidLookup(FaestParameters @params) {
		return (DerObjectIdentifier)faestOids.Get(@params);
	}

	internal static FaestParameters FaestParamsLookup(DerObjectIdentifier oid) {
		return (FaestParameters)faestParams.Get(oid);
	}

	internal static DerObjectIdentifier QruovOidLookup(QruovParameters @params) {
		return (DerObjectIdentifier)qruovOids.Get(@params);
	}

	internal static QruovParameters QruovParamsLookup(DerObjectIdentifier oid) {
		return (QruovParameters)qruovParams.Get(oid);
	}

	internal static DerObjectIdentifier SqisignOidLookup(SQIsignParameters @params) {
		return (DerObjectIdentifier)sqisignOids.Get(@params);
	}

	internal static SQIsignParameters SqisignParamsLookup(DerObjectIdentifier oid) {
		return (SQIsignParameters)sqisignParams.Get(oid);
	}

	internal static DerObjectIdentifier HaetaeOidLookup(HaetaeParameters @params) {
		return (DerObjectIdentifier)haetaeOids.Get(@params);
	}

	internal static HaetaeParameters HaetaeParamsLookup(DerObjectIdentifier oid) {
		return (HaetaeParameters)haetaeParams.Get(oid);
	}

	internal static DerObjectIdentifier MqomOidLookup(MqomParameters @params) {
		return (DerObjectIdentifier)mqomOids.Get(@params);
	}

	internal static MqomParameters MqomParamsLookup(DerObjectIdentifier oid) {
		return (MqomParameters)mqomParams.Get(oid);
	}

	internal static DerObjectIdentifier UovOidLookup(UovParameters @params) {
		return (DerObjectIdentifier)uovOids.Get(@params);
	}

	internal static UovParameters UovParamsLookup(DerObjectIdentifier oid) {
		return (UovParameters)uovParams.Get(oid);
	}

	internal static DerObjectIdentifier SdithOidLookup(SDitHParameters @params) {
		return (DerObjectIdentifier)sdithOids.Get(@params);
	}

	internal static SDitHParameters SdithParamsLookup(DerObjectIdentifier oid) {
		return (SDitHParameters)sdithParams.Get(oid);
	}

	private static bool IsRaw(byte[] data) {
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
		sikeOids = new HashMap<object, object>();
		sikeParams = new HashMap<object, object>();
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
		bikeOids = new HashMap<object, object>();
		bikeParams = new HashMap<object, object>();
		hqcOids = new HashMap<object, object>();
		hqcParams = new HashMap<object, object>();
		mayoOids = new HashMap<object, object>();
		mayoParams = new HashMap<object, object>();
		snovaOids = new HashMap<object, object>();
		snovaParams = new HashMap<object, object>();
		ntruPlusOids = new HashMap<object, object>();
		ntruPlusParams = new HashMap<object, object>();
		aimerOids = new HashMap<object, object>();
		aimerParams = new HashMap<object, object>();
		smaugTOids = new HashMap<object, object>();
		smaugTParams = new HashMap<object, object>();
		faestOids = new HashMap<object, object>();
		faestParams = new HashMap<object, object>();
		qruovOids = new HashMap<object, object>();
		qruovParams = new HashMap<object, object>();
		sqisignOids = new HashMap<object, object>();
		sqisignParams = new HashMap<object, object>();
		haetaeOids = new HashMap<object, object>();
		haetaeParams = new HashMap<object, object>();
		hawkOids = new HashMap<object, object>();
		hawkParams = new HashMap<object, object>();
		sdithOids = new HashMap<object, object>();
		sdithParams = new HashMap<object, object>();
		mqomOids = new HashMap<object, object>();
		mqomParams = new HashMap<object, object>();
		uovOids = new HashMap<object, object>();
		uovParams = new HashMap<object, object>();
		{
			saberOids.Put(SaberParameters.lightsaberkem128r3, IBCObjectIdentifiers.lightsaberkem128r3);
			saberOids.Put(SaberParameters.saberkem128r3, IBCObjectIdentifiers.saberkem128r3);
			saberOids.Put(SaberParameters.firesaberkem128r3, IBCObjectIdentifiers.firesaberkem128r3);
			saberOids.Put(SaberParameters.lightsaberkem192r3, IBCObjectIdentifiers.lightsaberkem192r3);
			saberOids.Put(SaberParameters.saberkem192r3, IBCObjectIdentifiers.saberkem192r3);
			saberOids.Put(SaberParameters.firesaberkem192r3, IBCObjectIdentifiers.firesaberkem192r3);
			saberOids.Put(SaberParameters.lightsaberkem256r3, IBCObjectIdentifiers.lightsaberkem256r3);
			saberOids.Put(SaberParameters.saberkem256r3, IBCObjectIdentifiers.saberkem256r3);
			saberOids.Put(SaberParameters.firesaberkem256r3, IBCObjectIdentifiers.firesaberkem256r3);
			saberOids.Put(SaberParameters.ulightsaberkemr3, IBCObjectIdentifiers.ulightsaberkemr3);
			saberOids.Put(SaberParameters.usaberkemr3, IBCObjectIdentifiers.usaberkemr3);
			saberOids.Put(SaberParameters.ufiresaberkemr3, IBCObjectIdentifiers.ufiresaberkemr3);
			saberOids.Put(SaberParameters.lightsaberkem90sr3, IBCObjectIdentifiers.lightsaberkem90sr3);
			saberOids.Put(SaberParameters.saberkem90sr3, IBCObjectIdentifiers.saberkem90sr3);
			saberOids.Put(SaberParameters.firesaberkem90sr3, IBCObjectIdentifiers.firesaberkem90sr3);
			saberOids.Put(SaberParameters.ulightsaberkem90sr3, IBCObjectIdentifiers.ulightsaberkem90sr3);
			saberOids.Put(SaberParameters.usaberkem90sr3, IBCObjectIdentifiers.usaberkem90sr3);
			saberOids.Put(SaberParameters.ufiresaberkem90sr3, IBCObjectIdentifiers.ufiresaberkem90sr3);
			saberParams.Put(IBCObjectIdentifiers.lightsaberkem128r3, SaberParameters.lightsaberkem128r3);
			saberParams.Put(IBCObjectIdentifiers.saberkem128r3, SaberParameters.saberkem128r3);
			saberParams.Put(IBCObjectIdentifiers.firesaberkem128r3, SaberParameters.firesaberkem128r3);
			saberParams.Put(IBCObjectIdentifiers.lightsaberkem192r3, SaberParameters.lightsaberkem192r3);
			saberParams.Put(IBCObjectIdentifiers.saberkem192r3, SaberParameters.saberkem192r3);
			saberParams.Put(IBCObjectIdentifiers.firesaberkem192r3, SaberParameters.firesaberkem192r3);
			saberParams.Put(IBCObjectIdentifiers.lightsaberkem256r3, SaberParameters.lightsaberkem256r3);
			saberParams.Put(IBCObjectIdentifiers.saberkem256r3, SaberParameters.saberkem256r3);
			saberParams.Put(IBCObjectIdentifiers.firesaberkem256r3, SaberParameters.firesaberkem256r3);
			saberParams.Put(IBCObjectIdentifiers.ulightsaberkemr3, SaberParameters.ulightsaberkemr3);
			saberParams.Put(IBCObjectIdentifiers.usaberkemr3, SaberParameters.usaberkemr3);
			saberParams.Put(IBCObjectIdentifiers.ufiresaberkemr3, SaberParameters.ufiresaberkemr3);
			saberParams.Put(IBCObjectIdentifiers.lightsaberkem90sr3, SaberParameters.lightsaberkem90sr3);
			saberParams.Put(IBCObjectIdentifiers.saberkem90sr3, SaberParameters.saberkem90sr3);
			saberParams.Put(IBCObjectIdentifiers.firesaberkem90sr3, SaberParameters.firesaberkem90sr3);
			saberParams.Put(IBCObjectIdentifiers.ulightsaberkem90sr3, SaberParameters.ulightsaberkem90sr3);
			saberParams.Put(IBCObjectIdentifiers.usaberkem90sr3, SaberParameters.usaberkem90sr3);
			saberParams.Put(IBCObjectIdentifiers.ufiresaberkem90sr3, SaberParameters.ufiresaberkem90sr3);
			ntruOids.Put(NtruParameters.NtruHps2048509, IBCObjectIdentifiers.ntruhps2048509);
			ntruOids.Put(NtruParameters.NtruHps2048677, IBCObjectIdentifiers.ntruhps2048677);
			ntruOids.Put(NtruParameters.NtruHps4096821, IBCObjectIdentifiers.ntruhps4096821);
			ntruOids.Put(NtruParameters.NtruHps40961229, IBCObjectIdentifiers.ntruhps40961229);
			ntruOids.Put(NtruParameters.NtruHrss701, IBCObjectIdentifiers.ntruhrss701);
			ntruOids.Put(NtruParameters.NtruHrss1373, IBCObjectIdentifiers.ntruhrss1373);
			ntruParams.Put(IBCObjectIdentifiers.ntruhps2048509, NtruParameters.NtruHps2048509);
			ntruParams.Put(IBCObjectIdentifiers.ntruhps2048677, NtruParameters.NtruHps2048677);
			ntruParams.Put(IBCObjectIdentifiers.ntruhps4096821, NtruParameters.NtruHps4096821);
			ntruParams.Put(IBCObjectIdentifiers.ntruhps40961229, NtruParameters.NtruHps40961229);
			ntruParams.Put(IBCObjectIdentifiers.ntruhrss701, NtruParameters.NtruHrss701);
			ntruParams.Put(IBCObjectIdentifiers.ntruhrss1373, NtruParameters.NtruHrss1373);
			falconOids.Put(FalconParameters.falcon_512, IBCObjectIdentifiers.falcon_512);
			falconOids.Put(FalconParameters.falcon_1024, IBCObjectIdentifiers.falcon_1024);
			falconParams.Put(IBCObjectIdentifiers.falcon_512, FalconParameters.falcon_512);
			falconParams.Put(IBCObjectIdentifiers.falcon_1024, FalconParameters.falcon_1024);
			falconParams.Put(IBCObjectIdentifiers.old_falcon_512, FalconParameters.falcon_512);
			falconParams.Put(IBCObjectIdentifiers.old_falcon_1024, FalconParameters.falcon_1024);
			ntruprimeOids.Put(NtruLPRimeParameters.ntrulpr653, IBCObjectIdentifiers.ntrulpr653);
			ntruprimeOids.Put(NtruLPRimeParameters.ntrulpr761, IBCObjectIdentifiers.ntrulpr761);
			ntruprimeOids.Put(NtruLPRimeParameters.ntrulpr857, IBCObjectIdentifiers.ntrulpr857);
			ntruprimeOids.Put(NtruLPRimeParameters.ntrulpr953, IBCObjectIdentifiers.ntrulpr953);
			ntruprimeOids.Put(NtruLPRimeParameters.ntrulpr1013, IBCObjectIdentifiers.ntrulpr1013);
			ntruprimeOids.Put(NtruLPRimeParameters.ntrulpr1277, IBCObjectIdentifiers.ntrulpr1277);
			ntruprimeParams.Put(IBCObjectIdentifiers.ntrulpr653, NtruLPRimeParameters.ntrulpr653);
			ntruprimeParams.Put(IBCObjectIdentifiers.ntrulpr761, NtruLPRimeParameters.ntrulpr761);
			ntruprimeParams.Put(IBCObjectIdentifiers.ntrulpr857, NtruLPRimeParameters.ntrulpr857);
			ntruprimeParams.Put(IBCObjectIdentifiers.ntrulpr953, NtruLPRimeParameters.ntrulpr953);
			ntruprimeParams.Put(IBCObjectIdentifiers.ntrulpr1013, NtruLPRimeParameters.ntrulpr1013);
			ntruprimeParams.Put(IBCObjectIdentifiers.ntrulpr1277, NtruLPRimeParameters.ntrulpr1277);
			sntruprimeOids.Put(SNtruPrimeParameters.sntrup653, IBCObjectIdentifiers.sntrup653);
			sntruprimeOids.Put(SNtruPrimeParameters.sntrup761, IBCObjectIdentifiers.sntrup761);
			sntruprimeOids.Put(SNtruPrimeParameters.sntrup857, IBCObjectIdentifiers.sntrup857);
			sntruprimeOids.Put(SNtruPrimeParameters.sntrup953, IBCObjectIdentifiers.sntrup953);
			sntruprimeOids.Put(SNtruPrimeParameters.sntrup1013, IBCObjectIdentifiers.sntrup1013);
			sntruprimeOids.Put(SNtruPrimeParameters.sntrup1277, IBCObjectIdentifiers.sntrup1277);
			sntruprimeParams.Put(IBCObjectIdentifiers.sntrup653, SNtruPrimeParameters.sntrup653);
			sntruprimeParams.Put(IBCObjectIdentifiers.sntrup761, SNtruPrimeParameters.sntrup761);
			sntruprimeParams.Put(IBCObjectIdentifiers.sntrup857, SNtruPrimeParameters.sntrup857);
			sntruprimeParams.Put(IBCObjectIdentifiers.sntrup953, SNtruPrimeParameters.sntrup953);
			sntruprimeParams.Put(IBCObjectIdentifiers.sntrup1013, SNtruPrimeParameters.sntrup1013);
			sntruprimeParams.Put(IBCObjectIdentifiers.sntrup1277, SNtruPrimeParameters.sntrup1277);
			dilithiumOids.Put(DilithiumParameters.Dilithium2, IBCObjectIdentifiers.dilithium2);
			dilithiumOids.Put(DilithiumParameters.Dilithium3, IBCObjectIdentifiers.dilithium3);
			dilithiumOids.Put(DilithiumParameters.Dilithium5, IBCObjectIdentifiers.dilithium5);
			dilithiumParams.Put(IBCObjectIdentifiers.dilithium2, DilithiumParameters.Dilithium2);
			dilithiumParams.Put(IBCObjectIdentifiers.dilithium3, DilithiumParameters.Dilithium3);
			dilithiumParams.Put(IBCObjectIdentifiers.dilithium5, DilithiumParameters.Dilithium5);
			bikeParams.Put(IBCObjectIdentifiers.bike128, BikeParameters.bike128);
			bikeParams.Put(IBCObjectIdentifiers.bike192, BikeParameters.bike192);
			bikeParams.Put(IBCObjectIdentifiers.bike256, BikeParameters.bike256);
			bikeOids.Put(BikeParameters.bike128, IBCObjectIdentifiers.bike128);
			bikeOids.Put(BikeParameters.bike192, IBCObjectIdentifiers.bike192);
			bikeOids.Put(BikeParameters.bike256, IBCObjectIdentifiers.bike256);
			hqcParams.Put(IBCObjectIdentifiers.hqc128, HqcParameters.hqc128);
			hqcParams.Put(IBCObjectIdentifiers.hqc192, HqcParameters.hqc192);
			hqcParams.Put(IBCObjectIdentifiers.hqc256, HqcParameters.hqc256);
			hqcOids.Put(HqcParameters.hqc128, IBCObjectIdentifiers.hqc128);
			hqcOids.Put(HqcParameters.hqc192, IBCObjectIdentifiers.hqc192);
			hqcOids.Put(HqcParameters.hqc256, IBCObjectIdentifiers.hqc256);
			sphincsPlusOids.Put(SphincsPlusParameters.sha2_128s_robust, IBCObjectIdentifiers.sphincsPlus_sha2_128s_r3);
			sphincsPlusOids.Put(SphincsPlusParameters.sha2_128f_robust, IBCObjectIdentifiers.sphincsPlus_sha2_128f_r3);
			sphincsPlusOids.Put(SphincsPlusParameters.shake_128s_robust, IBCObjectIdentifiers.sphincsPlus_shake_128s_r3);
			sphincsPlusOids.Put(SphincsPlusParameters.shake_128f_robust, IBCObjectIdentifiers.sphincsPlus_shake_128f_r3);
			sphincsPlusOids.Put(SphincsPlusParameters.haraka_128s, IBCObjectIdentifiers.sphincsPlus_haraka_128s_r3);
			sphincsPlusOids.Put(SphincsPlusParameters.haraka_128f, IBCObjectIdentifiers.sphincsPlus_haraka_128f_r3);
			sphincsPlusOids.Put(SphincsPlusParameters.sha2_192s_robust, IBCObjectIdentifiers.sphincsPlus_sha2_192s_r3);
			sphincsPlusOids.Put(SphincsPlusParameters.sha2_192f_robust, IBCObjectIdentifiers.sphincsPlus_sha2_192f_r3);
			sphincsPlusOids.Put(SphincsPlusParameters.shake_192s_robust, IBCObjectIdentifiers.sphincsPlus_shake_192s_r3);
			sphincsPlusOids.Put(SphincsPlusParameters.shake_192f_robust, IBCObjectIdentifiers.sphincsPlus_shake_192f_r3);
			sphincsPlusOids.Put(SphincsPlusParameters.haraka_192s, IBCObjectIdentifiers.sphincsPlus_haraka_192s_r3);
			sphincsPlusOids.Put(SphincsPlusParameters.haraka_192f, IBCObjectIdentifiers.sphincsPlus_haraka_192f_r3);
			sphincsPlusOids.Put(SphincsPlusParameters.sha2_256s_robust, IBCObjectIdentifiers.sphincsPlus_sha2_256s_r3);
			sphincsPlusOids.Put(SphincsPlusParameters.sha2_256f_robust, IBCObjectIdentifiers.sphincsPlus_sha2_256f_r3);
			sphincsPlusOids.Put(SphincsPlusParameters.shake_256s_robust, IBCObjectIdentifiers.sphincsPlus_shake_256s_r3);
			sphincsPlusOids.Put(SphincsPlusParameters.shake_256f_robust, IBCObjectIdentifiers.sphincsPlus_shake_256f_r3);
			sphincsPlusOids.Put(SphincsPlusParameters.haraka_256s, IBCObjectIdentifiers.sphincsPlus_haraka_256s_r3);
			sphincsPlusOids.Put(SphincsPlusParameters.haraka_256f, IBCObjectIdentifiers.sphincsPlus_haraka_256f_r3);
			sphincsPlusOids.Put(SphincsPlusParameters.haraka_128s_simple, IBCObjectIdentifiers.sphincsPlus_haraka_128s_r3_simple);
			sphincsPlusOids.Put(SphincsPlusParameters.haraka_128f_simple, IBCObjectIdentifiers.sphincsPlus_haraka_128f_r3_simple);
			sphincsPlusOids.Put(SphincsPlusParameters.haraka_192s_simple, IBCObjectIdentifiers.sphincsPlus_haraka_192s_r3_simple);
			sphincsPlusOids.Put(SphincsPlusParameters.haraka_192f_simple, IBCObjectIdentifiers.sphincsPlus_haraka_192f_r3_simple);
			sphincsPlusOids.Put(SphincsPlusParameters.haraka_256s_simple, IBCObjectIdentifiers.sphincsPlus_haraka_256s_r3_simple);
			sphincsPlusOids.Put(SphincsPlusParameters.haraka_256f_simple, IBCObjectIdentifiers.sphincsPlus_haraka_256f_r3_simple);
			sphincsPlusOids.Put(SphincsPlusParameters.sha2_128s, IBCObjectIdentifiers.sphincsPlus_sha2_128s);
			sphincsPlusOids.Put(SphincsPlusParameters.sha2_128f, IBCObjectIdentifiers.sphincsPlus_sha2_128f);
			sphincsPlusOids.Put(SphincsPlusParameters.sha2_192s, IBCObjectIdentifiers.sphincsPlus_sha2_192s);
			sphincsPlusOids.Put(SphincsPlusParameters.sha2_192f, IBCObjectIdentifiers.sphincsPlus_sha2_192f);
			sphincsPlusOids.Put(SphincsPlusParameters.sha2_256s, IBCObjectIdentifiers.sphincsPlus_sha2_256s);
			sphincsPlusOids.Put(SphincsPlusParameters.sha2_256f, IBCObjectIdentifiers.sphincsPlus_sha2_256f);
			sphincsPlusOids.Put(SphincsPlusParameters.shake_128s, IBCObjectIdentifiers.sphincsPlus_shake_128s);
			sphincsPlusOids.Put(SphincsPlusParameters.shake_128f, IBCObjectIdentifiers.sphincsPlus_shake_128f);
			sphincsPlusOids.Put(SphincsPlusParameters.shake_192s, IBCObjectIdentifiers.sphincsPlus_shake_192s);
			sphincsPlusOids.Put(SphincsPlusParameters.shake_192f, IBCObjectIdentifiers.sphincsPlus_shake_192f);
			sphincsPlusOids.Put(SphincsPlusParameters.shake_256s, IBCObjectIdentifiers.sphincsPlus_shake_256s);
			sphincsPlusOids.Put(SphincsPlusParameters.shake_256f, IBCObjectIdentifiers.sphincsPlus_shake_256f);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_sha2_128s, SphincsPlusParameters.sha2_128s);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_sha2_128f, SphincsPlusParameters.sha2_128f);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_shake_128s, SphincsPlusParameters.shake_128s);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_shake_128f, SphincsPlusParameters.shake_128f);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_sha2_192s, SphincsPlusParameters.sha2_192s);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_sha2_192f, SphincsPlusParameters.sha2_192f);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_shake_192s, SphincsPlusParameters.shake_192s);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_shake_192f, SphincsPlusParameters.shake_192f);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_sha2_256s, SphincsPlusParameters.sha2_256s);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_sha2_256f, SphincsPlusParameters.sha2_256f);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_shake_256s, SphincsPlusParameters.shake_256s);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_shake_256f, SphincsPlusParameters.shake_256f);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_sha2_128s_r3, SphincsPlusParameters.sha2_128s_robust);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_sha2_128f_r3, SphincsPlusParameters.sha2_128f_robust);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_shake_128s_r3, SphincsPlusParameters.shake_128s_robust);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_shake_128f_r3, SphincsPlusParameters.shake_128f_robust);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_haraka_128s_r3, SphincsPlusParameters.haraka_128s);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_haraka_128f_r3, SphincsPlusParameters.haraka_128f);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_sha2_192s_r3, SphincsPlusParameters.sha2_192s_robust);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_sha2_192f_r3, SphincsPlusParameters.sha2_192f_robust);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_shake_192s_r3, SphincsPlusParameters.shake_192s_robust);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_shake_192f_r3, SphincsPlusParameters.shake_192f_robust);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_haraka_192s_r3, SphincsPlusParameters.haraka_192s);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_haraka_192f_r3, SphincsPlusParameters.haraka_192f);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_sha2_256s_r3, SphincsPlusParameters.sha2_256s_robust);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_sha2_256f_r3, SphincsPlusParameters.sha2_256f_robust);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_shake_256s_r3, SphincsPlusParameters.shake_256s_robust);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_shake_256f_r3, SphincsPlusParameters.shake_256f_robust);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_haraka_256s_r3, SphincsPlusParameters.haraka_256s);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_haraka_256f_r3, SphincsPlusParameters.haraka_256f);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_sha2_128s_r3_simple, SphincsPlusParameters.sha2_128s);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_sha2_128f_r3_simple, SphincsPlusParameters.sha2_128f);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_shake_128s_r3_simple, SphincsPlusParameters.shake_128s);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_shake_128f_r3_simple, SphincsPlusParameters.shake_128f);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_haraka_128s_r3_simple, SphincsPlusParameters.haraka_128s_simple);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_haraka_128f_r3_simple, SphincsPlusParameters.haraka_128f_simple);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_sha2_192s_r3_simple, SphincsPlusParameters.sha2_192s);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_sha2_192f_r3_simple, SphincsPlusParameters.sha2_192f);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_shake_192s_r3_simple, SphincsPlusParameters.shake_192s);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_shake_192f_r3_simple, SphincsPlusParameters.shake_192f);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_haraka_192s_r3_simple, SphincsPlusParameters.haraka_192s_simple);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_haraka_192f_r3_simple, SphincsPlusParameters.haraka_192f_simple);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_sha2_256s_r3_simple, SphincsPlusParameters.sha2_256s);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_sha2_256f_r3_simple, SphincsPlusParameters.sha2_256f);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_shake_256s_r3_simple, SphincsPlusParameters.shake_256s);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_shake_256f_r3_simple, SphincsPlusParameters.shake_256f);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_haraka_256s_r3_simple, SphincsPlusParameters.haraka_256s_simple);
			sphincsPlusParams.Put(IBCObjectIdentifiers.sphincsPlus_haraka_256f_r3_simple, SphincsPlusParameters.haraka_256f_simple);
			mayoOids.Put(MayoParameters.mayo1, IBCObjectIdentifiers.mayo_1_r3);
			mayoOids.Put(MayoParameters.mayo2, IBCObjectIdentifiers.mayo_2_r3);
			mayoOids.Put(MayoParameters.mayo3, IBCObjectIdentifiers.mayo_3_r3);
			mayoOids.Put(MayoParameters.mayo5, IBCObjectIdentifiers.mayo_5_r3);
			mayoParams.Put(IBCObjectIdentifiers.mayo_1_r3, MayoParameters.mayo1);
			mayoParams.Put(IBCObjectIdentifiers.mayo_2_r3, MayoParameters.mayo2);
			mayoParams.Put(IBCObjectIdentifiers.mayo_3_r3, MayoParameters.mayo3);
			mayoParams.Put(IBCObjectIdentifiers.mayo_5_r3, MayoParameters.mayo5);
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
			aimerParams.Put(IBCObjectIdentifiers.aimer_128f, AIMerParameters.aimer128f);
			aimerParams.Put(IBCObjectIdentifiers.aimer_128s, AIMerParameters.aimer128s);
			aimerParams.Put(IBCObjectIdentifiers.aimer_192f, AIMerParameters.aimer192f);
			aimerParams.Put(IBCObjectIdentifiers.aimer_192s, AIMerParameters.aimer192s);
			aimerParams.Put(IBCObjectIdentifiers.aimer_256f, AIMerParameters.aimer256f);
			aimerParams.Put(IBCObjectIdentifiers.aimer_256s, AIMerParameters.aimer256s);
			aimerOids.Put(AIMerParameters.aimer128f, IBCObjectIdentifiers.aimer_128f);
			aimerOids.Put(AIMerParameters.aimer128s, IBCObjectIdentifiers.aimer_128s);
			aimerOids.Put(AIMerParameters.aimer192f, IBCObjectIdentifiers.aimer_192f);
			aimerOids.Put(AIMerParameters.aimer192s, IBCObjectIdentifiers.aimer_192s);
			aimerOids.Put(AIMerParameters.aimer256f, IBCObjectIdentifiers.aimer_256f);
			aimerOids.Put(AIMerParameters.aimer256s, IBCObjectIdentifiers.aimer_256s);
			smaugTParams.Put(IBCObjectIdentifiers.smaugt_mode1, SmaugTParameters.smaugt_mode1);
			smaugTParams.Put(IBCObjectIdentifiers.smaugt_mode3, SmaugTParameters.smaugt_mode3);
			smaugTParams.Put(IBCObjectIdentifiers.smaugt_mode5, SmaugTParameters.smaugt_mode5);
			smaugTParams.Put(IBCObjectIdentifiers.smaugt_modet, SmaugTParameters.smaugt_modet);
			smaugTOids.Put(SmaugTParameters.smaugt_mode1, IBCObjectIdentifiers.smaugt_mode1);
			smaugTOids.Put(SmaugTParameters.smaugt_mode3, IBCObjectIdentifiers.smaugt_mode3);
			smaugTOids.Put(SmaugTParameters.smaugt_mode5, IBCObjectIdentifiers.smaugt_mode5);
			smaugTOids.Put(SmaugTParameters.smaugt_modet, IBCObjectIdentifiers.smaugt_modet);
			faestOids.Put(FaestParameters.faest_128s, IBCObjectIdentifiers.faest_128s);
			faestOids.Put(FaestParameters.faest_128f, IBCObjectIdentifiers.faest_128f);
			faestOids.Put(FaestParameters.faest_192s, IBCObjectIdentifiers.faest_192s);
			faestOids.Put(FaestParameters.faest_192f, IBCObjectIdentifiers.faest_192f);
			faestOids.Put(FaestParameters.faest_256s, IBCObjectIdentifiers.faest_256s);
			faestOids.Put(FaestParameters.faest_256f, IBCObjectIdentifiers.faest_256f);
			faestOids.Put(FaestParameters.faest_em_128s, IBCObjectIdentifiers.faest_em_128s);
			faestOids.Put(FaestParameters.faest_em_128f, IBCObjectIdentifiers.faest_em_128f);
			faestOids.Put(FaestParameters.faest_em_192s, IBCObjectIdentifiers.faest_em_192s);
			faestOids.Put(FaestParameters.faest_em_192f, IBCObjectIdentifiers.faest_em_192f);
			faestOids.Put(FaestParameters.faest_em_256s, IBCObjectIdentifiers.faest_em_256s);
			faestOids.Put(FaestParameters.faest_em_256f, IBCObjectIdentifiers.faest_em_256f);
			faestParams.Put(IBCObjectIdentifiers.faest_128s, FaestParameters.faest_128s);
			faestParams.Put(IBCObjectIdentifiers.faest_128f, FaestParameters.faest_128f);
			faestParams.Put(IBCObjectIdentifiers.faest_192s, FaestParameters.faest_192s);
			faestParams.Put(IBCObjectIdentifiers.faest_192f, FaestParameters.faest_192f);
			faestParams.Put(IBCObjectIdentifiers.faest_256s, FaestParameters.faest_256s);
			faestParams.Put(IBCObjectIdentifiers.faest_256f, FaestParameters.faest_256f);
			faestParams.Put(IBCObjectIdentifiers.faest_em_128s, FaestParameters.faest_em_128s);
			faestParams.Put(IBCObjectIdentifiers.faest_em_128f, FaestParameters.faest_em_128f);
			faestParams.Put(IBCObjectIdentifiers.faest_em_192s, FaestParameters.faest_em_192s);
			faestParams.Put(IBCObjectIdentifiers.faest_em_192f, FaestParameters.faest_em_192f);
			faestParams.Put(IBCObjectIdentifiers.faest_em_256s, FaestParameters.faest_em_256s);
			faestParams.Put(IBCObjectIdentifiers.faest_em_256f, FaestParameters.faest_em_256f);
			// QR-UOV — SHAKE-PRG variants are the OID-mapped canonical form.
			qruovOids.Put(QruovParameters.qruov_1_q127_L3_v156_m54_shake, IBCObjectIdentifiers.qruov1q127L3v156m54);
			qruovOids.Put(QruovParameters.qruov_1_q31_L3_v165_m60_shake, IBCObjectIdentifiers.qruov1q31L3v165m60);
			qruovOids.Put(QruovParameters.qruov_1_q31_L10_v600_m70_shake, IBCObjectIdentifiers.qruov1q31L10v600m70);
			qruovOids.Put(QruovParameters.qruov_1_q7_L10_v740_m100_shake, IBCObjectIdentifiers.qruov1q7L10v740m100);
			qruovOids.Put(QruovParameters.qruov_3_q127_L3_v228_m78_shake, IBCObjectIdentifiers.qruov3q127L3v228m78);
			qruovOids.Put(QruovParameters.qruov_3_q31_L3_v246_m87_shake, IBCObjectIdentifiers.qruov3q31L3v246m87);
			qruovOids.Put(QruovParameters.qruov_3_q31_L10_v890_m100_shake, IBCObjectIdentifiers.qruov3q31L10v890m100);
			qruovOids.Put(QruovParameters.qruov_3_q7_L10_v1100_m140_shake, IBCObjectIdentifiers.qruov3q7L10v1100m140);
			qruovOids.Put(QruovParameters.qruov_5_q127_L3_v306_m105_shake, IBCObjectIdentifiers.qruov5q127L3v306m105);
			qruovOids.Put(QruovParameters.qruov_5_q31_L3_v324_m114_shake, IBCObjectIdentifiers.qruov5q31L3v324m114);
			qruovOids.Put(QruovParameters.qruov_5_q31_L10_v1120_m120_shake, IBCObjectIdentifiers.qruov5q31L10v1120m120);
			qruovOids.Put(QruovParameters.qruov_5_q7_L10_v1490_m190_shake, IBCObjectIdentifiers.qruov5q7L10v1490m190);
			qruovParams.Put(IBCObjectIdentifiers.qruov1q127L3v156m54, QruovParameters.qruov_1_q127_L3_v156_m54_shake);
			qruovParams.Put(IBCObjectIdentifiers.qruov1q31L3v165m60, QruovParameters.qruov_1_q31_L3_v165_m60_shake);
			qruovParams.Put(IBCObjectIdentifiers.qruov1q31L10v600m70, QruovParameters.qruov_1_q31_L10_v600_m70_shake);
			qruovParams.Put(IBCObjectIdentifiers.qruov1q7L10v740m100, QruovParameters.qruov_1_q7_L10_v740_m100_shake);
			qruovParams.Put(IBCObjectIdentifiers.qruov3q127L3v228m78, QruovParameters.qruov_3_q127_L3_v228_m78_shake);
			qruovParams.Put(IBCObjectIdentifiers.qruov3q31L3v246m87, QruovParameters.qruov_3_q31_L3_v246_m87_shake);
			qruovParams.Put(IBCObjectIdentifiers.qruov3q31L10v890m100, QruovParameters.qruov_3_q31_L10_v890_m100_shake);
			qruovParams.Put(IBCObjectIdentifiers.qruov3q7L10v1100m140, QruovParameters.qruov_3_q7_L10_v1100_m140_shake);
			qruovParams.Put(IBCObjectIdentifiers.qruov5q127L3v306m105, QruovParameters.qruov_5_q127_L3_v306_m105_shake);
			qruovParams.Put(IBCObjectIdentifiers.qruov5q31L3v324m114, QruovParameters.qruov_5_q31_L3_v324_m114_shake);
			qruovParams.Put(IBCObjectIdentifiers.qruov5q31L10v1120m120, QruovParameters.qruov_5_q31_L10_v1120_m120_shake);
			qruovParams.Put(IBCObjectIdentifiers.qruov5q7L10v1490m190, QruovParameters.qruov_5_q7_L10_v1490_m190_shake);
			sqisignOids.Put(SQIsignParameters.sqisign_lvl1, IBCObjectIdentifiers.sqisign_lvl1_r3);
			sqisignOids.Put(SQIsignParameters.sqisign_lvl3, IBCObjectIdentifiers.sqisign_lvl3_r3);
			sqisignOids.Put(SQIsignParameters.sqisign_lvl5, IBCObjectIdentifiers.sqisign_lvl5_r3);
			sqisignParams.Put(IBCObjectIdentifiers.sqisign_lvl1_r3, SQIsignParameters.sqisign_lvl1);
			sqisignParams.Put(IBCObjectIdentifiers.sqisign_lvl3_r3, SQIsignParameters.sqisign_lvl3);
			sqisignParams.Put(IBCObjectIdentifiers.sqisign_lvl5_r3, SQIsignParameters.sqisign_lvl5);
			haetaeOids.Put(HaetaeParameters.haetae2, IBCObjectIdentifiers.haetae2);
			haetaeOids.Put(HaetaeParameters.haetae3, IBCObjectIdentifiers.haetae3);
			haetaeOids.Put(HaetaeParameters.haetae5, IBCObjectIdentifiers.haetae5);
			haetaeParams.Put(IBCObjectIdentifiers.haetae2, HaetaeParameters.haetae2);
			haetaeParams.Put(IBCObjectIdentifiers.haetae3, HaetaeParameters.haetae3);
			haetaeParams.Put(IBCObjectIdentifiers.haetae5, HaetaeParameters.haetae5);
			hawkOids.Put(HawkParameters.Hawk_256, IBCObjectIdentifiers.hawk256);
			hawkOids.Put(HawkParameters.Hawk_512, IBCObjectIdentifiers.hawk512);
			hawkOids.Put(HawkParameters.Hawk_1024, IBCObjectIdentifiers.hawk1024);
			hawkParams.Put(IBCObjectIdentifiers.hawk256, HawkParameters.Hawk_256);
			hawkParams.Put(IBCObjectIdentifiers.hawk512, HawkParameters.Hawk_512);
			hawkParams.Put(IBCObjectIdentifiers.hawk1024, HawkParameters.Hawk_1024);
			MqomParameters[] mqomAll = new MqomParameters[] { MqomParameters.mqom2_cat1_gf2_fast_r3, MqomParameters.mqom2_cat1_gf2_fast_r5, MqomParameters.mqom2_cat1_gf2_short_r3, MqomParameters.mqom2_cat1_gf2_short_r5, MqomParameters.mqom2_cat1_gf16_fast_r3, MqomParameters.mqom2_cat1_gf16_fast_r5, MqomParameters.mqom2_cat1_gf16_short_r3, MqomParameters.mqom2_cat1_gf16_short_r5, MqomParameters.mqom2_cat1_gf256_fast_r3, MqomParameters.mqom2_cat1_gf256_fast_r5, MqomParameters.mqom2_cat1_gf256_short_r3, MqomParameters.mqom2_cat1_gf256_short_r5, MqomParameters.mqom2_cat3_gf2_fast_r3, MqomParameters.mqom2_cat3_gf2_fast_r5, MqomParameters.mqom2_cat3_gf2_short_r3, MqomParameters.mqom2_cat3_gf2_short_r5, MqomParameters.mqom2_cat3_gf16_fast_r3, MqomParameters.mqom2_cat3_gf16_fast_r5, MqomParameters.mqom2_cat3_gf16_short_r3, MqomParameters.mqom2_cat3_gf16_short_r5, MqomParameters.mqom2_cat3_gf256_fast_r3, MqomParameters.mqom2_cat3_gf256_fast_r5, MqomParameters.mqom2_cat3_gf256_short_r3, MqomParameters.mqom2_cat3_gf256_short_r5, MqomParameters.mqom2_cat5_gf2_fast_r3, MqomParameters.mqom2_cat5_gf2_fast_r5, MqomParameters.mqom2_cat5_gf2_short_r3, MqomParameters.mqom2_cat5_gf2_short_r5, MqomParameters.mqom2_cat5_gf16_fast_r3, MqomParameters.mqom2_cat5_gf16_fast_r5, MqomParameters.mqom2_cat5_gf16_short_r3, MqomParameters.mqom2_cat5_gf16_short_r5, MqomParameters.mqom2_cat5_gf256_fast_r3, MqomParameters.mqom2_cat5_gf256_fast_r5, MqomParameters.mqom2_cat5_gf256_short_r3, MqomParameters.mqom2_cat5_gf256_short_r5 };
			DerObjectIdentifier[] mqomOidArr = new DerObjectIdentifier[] { IBCObjectIdentifiers.mqom2_cat1_gf2_fast_r3, IBCObjectIdentifiers.mqom2_cat1_gf2_fast_r5, IBCObjectIdentifiers.mqom2_cat1_gf2_short_r3, IBCObjectIdentifiers.mqom2_cat1_gf2_short_r5, IBCObjectIdentifiers.mqom2_cat1_gf16_fast_r3, IBCObjectIdentifiers.mqom2_cat1_gf16_fast_r5, IBCObjectIdentifiers.mqom2_cat1_gf16_short_r3, IBCObjectIdentifiers.mqom2_cat1_gf16_short_r5, IBCObjectIdentifiers.mqom2_cat1_gf256_fast_r3, IBCObjectIdentifiers.mqom2_cat1_gf256_fast_r5, IBCObjectIdentifiers.mqom2_cat1_gf256_short_r3, IBCObjectIdentifiers.mqom2_cat1_gf256_short_r5, IBCObjectIdentifiers.mqom2_cat3_gf2_fast_r3, IBCObjectIdentifiers.mqom2_cat3_gf2_fast_r5, IBCObjectIdentifiers.mqom2_cat3_gf2_short_r3, IBCObjectIdentifiers.mqom2_cat3_gf2_short_r5, IBCObjectIdentifiers.mqom2_cat3_gf16_fast_r3, IBCObjectIdentifiers.mqom2_cat3_gf16_fast_r5, IBCObjectIdentifiers.mqom2_cat3_gf16_short_r3, IBCObjectIdentifiers.mqom2_cat3_gf16_short_r5, IBCObjectIdentifiers.mqom2_cat3_gf256_fast_r3, IBCObjectIdentifiers.mqom2_cat3_gf256_fast_r5, IBCObjectIdentifiers.mqom2_cat3_gf256_short_r3, IBCObjectIdentifiers.mqom2_cat3_gf256_short_r5, IBCObjectIdentifiers.mqom2_cat5_gf2_fast_r3, IBCObjectIdentifiers.mqom2_cat5_gf2_fast_r5, IBCObjectIdentifiers.mqom2_cat5_gf2_short_r3, IBCObjectIdentifiers.mqom2_cat5_gf2_short_r5, IBCObjectIdentifiers.mqom2_cat5_gf16_fast_r3, IBCObjectIdentifiers.mqom2_cat5_gf16_fast_r5, IBCObjectIdentifiers.mqom2_cat5_gf16_short_r3, IBCObjectIdentifiers.mqom2_cat5_gf16_short_r5, IBCObjectIdentifiers.mqom2_cat5_gf256_fast_r3, IBCObjectIdentifiers.mqom2_cat5_gf256_fast_r5, IBCObjectIdentifiers.mqom2_cat5_gf256_short_r3, IBCObjectIdentifiers.mqom2_cat5_gf256_short_r5 };
			for (int i = 0; i < mqomAll.Length; i++) {
				mqomOids.Put(mqomAll[i], mqomOidArr[i]);
				mqomParams.Put(mqomOidArr[i], mqomAll[i]);
			}
			UovParameters[] uovAll = new UovParameters[] { UovParameters.uov_Is, UovParameters.uov_Is_pkc, UovParameters.uov_Is_pkc_skc, UovParameters.uov_Ip, UovParameters.uov_Ip_pkc, UovParameters.uov_Ip_pkc_skc, UovParameters.uov_III, UovParameters.uov_III_pkc, UovParameters.uov_III_pkc_skc, UovParameters.uov_V, UovParameters.uov_V_pkc, UovParameters.uov_V_pkc_skc };
			DerObjectIdentifier[] uovOidArr = new DerObjectIdentifier[] { IBCObjectIdentifiers.uov_Is_classic, IBCObjectIdentifiers.uov_Is_pkc, IBCObjectIdentifiers.uov_Is_pkc_skc, IBCObjectIdentifiers.uov_Ip_classic, IBCObjectIdentifiers.uov_Ip_pkc, IBCObjectIdentifiers.uov_Ip_pkc_skc, IBCObjectIdentifiers.uov_III_classic, IBCObjectIdentifiers.uov_III_pkc, IBCObjectIdentifiers.uov_III_pkc_skc, IBCObjectIdentifiers.uov_V_classic, IBCObjectIdentifiers.uov_V_pkc, IBCObjectIdentifiers.uov_V_pkc_skc };
			for (int i = 0; i < uovAll.Length; i++) {
				uovOids.Put(uovAll[i], uovOidArr[i]);
				uovParams.Put(uovOidArr[i], uovAll[i]);
			}
			sdithOids.Put(SDitHParameters.sdith_hypercube_cat1_gf256, IBCObjectIdentifiers.sdith_hypercube_cat1_gf256);
			sdithOids.Put(SDitHParameters.sdith_hypercube_cat3_gf256, IBCObjectIdentifiers.sdith_hypercube_cat3_gf256);
			sdithOids.Put(SDitHParameters.sdith_hypercube_cat5_gf256, IBCObjectIdentifiers.sdith_hypercube_cat5_gf256);
			sdithOids.Put(SDitHParameters.sdith_hypercube_cat1_p251, IBCObjectIdentifiers.sdith_hypercube_cat1_p251);
			sdithOids.Put(SDitHParameters.sdith_hypercube_cat3_p251, IBCObjectIdentifiers.sdith_hypercube_cat3_p251);
			sdithOids.Put(SDitHParameters.sdith_hypercube_cat5_p251, IBCObjectIdentifiers.sdith_hypercube_cat5_p251);
			sdithParams.Put(IBCObjectIdentifiers.sdith_hypercube_cat1_gf256, SDitHParameters.sdith_hypercube_cat1_gf256);
			sdithParams.Put(IBCObjectIdentifiers.sdith_hypercube_cat3_gf256, SDitHParameters.sdith_hypercube_cat3_gf256);
			sdithParams.Put(IBCObjectIdentifiers.sdith_hypercube_cat5_gf256, SDitHParameters.sdith_hypercube_cat5_gf256);
			sdithParams.Put(IBCObjectIdentifiers.sdith_hypercube_cat1_p251, SDitHParameters.sdith_hypercube_cat1_p251);
			sdithParams.Put(IBCObjectIdentifiers.sdith_hypercube_cat3_p251, SDitHParameters.sdith_hypercube_cat3_p251);
			sdithParams.Put(IBCObjectIdentifiers.sdith_hypercube_cat5_p251, SDitHParameters.sdith_hypercube_cat5_p251);
			sdithOids.Put(SDitHParameters.sdith_threshold_cat1_gf256, IBCObjectIdentifiers.sdith_threshold_cat1_gf256);
			sdithOids.Put(SDitHParameters.sdith_threshold_cat3_gf256, IBCObjectIdentifiers.sdith_threshold_cat3_gf256);
			sdithOids.Put(SDitHParameters.sdith_threshold_cat5_gf256, IBCObjectIdentifiers.sdith_threshold_cat5_gf256);
			sdithOids.Put(SDitHParameters.sdith_threshold_cat1_p251, IBCObjectIdentifiers.sdith_threshold_cat1_p251);
			sdithOids.Put(SDitHParameters.sdith_threshold_cat3_p251, IBCObjectIdentifiers.sdith_threshold_cat3_p251);
			sdithOids.Put(SDitHParameters.sdith_threshold_cat5_p251, IBCObjectIdentifiers.sdith_threshold_cat5_p251);
			sdithParams.Put(IBCObjectIdentifiers.sdith_threshold_cat1_gf256, SDitHParameters.sdith_threshold_cat1_gf256);
			sdithParams.Put(IBCObjectIdentifiers.sdith_threshold_cat3_gf256, SDitHParameters.sdith_threshold_cat3_gf256);
			sdithParams.Put(IBCObjectIdentifiers.sdith_threshold_cat5_gf256, SDitHParameters.sdith_threshold_cat5_gf256);
			sdithParams.Put(IBCObjectIdentifiers.sdith_threshold_cat1_p251, SDitHParameters.sdith_threshold_cat1_p251);
			sdithParams.Put(IBCObjectIdentifiers.sdith_threshold_cat3_p251, SDitHParameters.sdith_threshold_cat3_p251);
			sdithParams.Put(IBCObjectIdentifiers.sdith_threshold_cat5_p251, SDitHParameters.sdith_threshold_cat5_p251);
		}
		{
			// keys from 1.81 to 1.87 name their parameter set by a legacy OID: read it, but write the current one
			Map<object, object>[] roundParams = new Map<object, object>[] { snovaParams, faestParams, mqomParams, uovParams, qruovParams, sdithParams };
			for (Iterator<object> it = LegacyRoundOids.LegacyOids(); it.HasNext(); ) {
				DerObjectIdentifier legacy = (DerObjectIdentifier)it.Next();
				DerObjectIdentifier current = LegacyRoundOids.GetCurrent(legacy);
				for (int i = 0; i != roundParams.Length; i++) {
					if (roundParams[i].ContainsKey(current)) {
						roundParams[i].Put(legacy, roundParams[i].Get(current));
					}
				}
			}
		}
	}
}
