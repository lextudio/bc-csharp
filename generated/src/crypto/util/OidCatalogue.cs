namespace Org.BouncyCastle.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using GMObjectIdentifiers = Org.BouncyCastle.Asn1.GM.GMObjectIdentifiers;
using IKisaObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Kisa.IKisaObjectIdentifiers;
using INsriObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Nsri.INsriObjectIdentifiers;
using INttObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Ntt.INttObjectIdentifiers;
using NistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.NistObjectIdentifiers;

/*
 * Catalogue of content-encryption algorithm OIDs used where code only needs to
 * identify the parameter form or block size family for an algorithm.
 * <p>
 * The methods in this class are membership tests only. They do not provide key
 * sizes, JCA names, or provider registration aliases.
 */
internal sealed partial class OidCatalogue {
	private static readonly Set<DerObjectIdentifier> CcmAlgs;

	private static readonly Set<DerObjectIdentifier> GcmAlgs;

	private static readonly Set<DerObjectIdentifier> Cbc128Algs;

	private OidCatalogue() {
	}

	/*
	 * Return whether the OID identifies a CCM content-encryption algorithm
	 * whose parameters are encoded as CCMParameters.
	 *
	 * @param algorithm candidate algorithm OID.
	 * @return true if the OID is a known CCM content-encryption algorithm.
	 */
	public static bool IsCcm(DerObjectIdentifier algorithm) {
		return CcmAlgs.Contains(algorithm);
	}

	/*
	 * Return whether the OID identifies a GCM content-encryption algorithm
	 * whose parameters are encoded as GCMParameters.
	 *
	 * @param algorithm candidate algorithm OID.
	 * @return true if the OID is a known GCM content-encryption algorithm.
	 */
	public static bool IsGcm(DerObjectIdentifier algorithm) {
		return GcmAlgs.Contains(algorithm);
	}

	/*
	 * Return whether the OID identifies a CBC content-encryption algorithm
	 * with a 128-bit block size and an IV encoded as an octet string.
	 *
	 * @param algorithm candidate algorithm OID.
	 * @return true if the OID is a known 128-bit block CBC content-encryption algorithm.
	 */
	public static bool IsCbc128(DerObjectIdentifier algorithm) {
		return Cbc128Algs.Contains(algorithm);
	}

	static OidCatalogue() {
		CcmAlgs = new HashSet<DerObjectIdentifier>();
		GcmAlgs = new HashSet<DerObjectIdentifier>();
		Cbc128Algs = new HashSet<DerObjectIdentifier>();
		{
			CcmAlgs.Add(NistObjectIdentifiers.IdAes128Ccm);
			CcmAlgs.Add(NistObjectIdentifiers.IdAes192Ccm);
			CcmAlgs.Add(NistObjectIdentifiers.IdAes256Ccm);
			CcmAlgs.Add(INsriObjectIdentifiers.id_aria128_ccm);
			CcmAlgs.Add(INsriObjectIdentifiers.id_aria192_ccm);
			CcmAlgs.Add(INsriObjectIdentifiers.id_aria256_ccm);
			CcmAlgs.Add(GMObjectIdentifiers.sms4_ccm);
			GcmAlgs.Add(NistObjectIdentifiers.IdAes128Gcm);
			GcmAlgs.Add(NistObjectIdentifiers.IdAes192Gcm);
			GcmAlgs.Add(NistObjectIdentifiers.IdAes256Gcm);
			GcmAlgs.Add(INsriObjectIdentifiers.id_aria128_gcm);
			GcmAlgs.Add(INsriObjectIdentifiers.id_aria192_gcm);
			GcmAlgs.Add(INsriObjectIdentifiers.id_aria256_gcm);
			GcmAlgs.Add(GMObjectIdentifiers.sms4_gcm);
			Cbc128Algs.Add(NistObjectIdentifiers.IdAes128Cbc);
			Cbc128Algs.Add(NistObjectIdentifiers.IdAes192Cbc);
			Cbc128Algs.Add(NistObjectIdentifiers.IdAes256Cbc);
			Cbc128Algs.Add(INttObjectIdentifiers.id_camellia128_cbc);
			Cbc128Algs.Add(INttObjectIdentifiers.id_camellia192_cbc);
			Cbc128Algs.Add(INttObjectIdentifiers.id_camellia256_cbc);
			Cbc128Algs.Add(IKisaObjectIdentifiers.id_seedCBC);
			Cbc128Algs.Add(GMObjectIdentifiers.sms4_cbc);
		}
	}
}
