namespace Org.BouncyCastle.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using IGMObjectIdentifiers = Org.BouncyCastle.Asn1.GM.IGMObjectIdentifiers;
using IKisaObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Kisa.IKisaObjectIdentifiers;
using INsriObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Nsri.INsriObjectIdentifiers;
using INttObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Ntt.INttObjectIdentifiers;
using INistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.INistObjectIdentifiers;

/// <summary>
/// Catalogue of content-encryption algorithm OIDs used where code only needs to
/// identify the parameter form or block size family for an algorithm.
/// </summary>
/// <remarks>
/// The methods in this class are membership tests only. They do not provide key
/// sizes, JCA names, or provider registration aliases.
/// </remarks>
internal sealed partial class OidCatalogue {
	private static readonly Set<DerObjectIdentifier> CcmAlgs;

	private static readonly Set<DerObjectIdentifier> GcmAlgs;

	private static readonly Set<DerObjectIdentifier> Cbc128Algs;

	private OidCatalogue() {
	}

	/// <summary>
	/// Return whether the OID identifies a CCM content-encryption algorithm
	/// whose parameters are encoded as CCMParameters.
	/// </summary>
	/// <param name="algorithm">candidate algorithm OID.</param>
	/// <returns>true if the OID is a known CCM content-encryption algorithm.</returns>
	public static bool IsCcm(DerObjectIdentifier algorithm) {
		return CcmAlgs.Contains(algorithm);
	}

	/// <summary>
	/// Return whether the OID identifies a GCM content-encryption algorithm
	/// whose parameters are encoded as GCMParameters.
	/// </summary>
	/// <param name="algorithm">candidate algorithm OID.</param>
	/// <returns>true if the OID is a known GCM content-encryption algorithm.</returns>
	public static bool IsGcm(DerObjectIdentifier algorithm) {
		return GcmAlgs.Contains(algorithm);
	}

	/// <summary>
	/// Return whether the OID identifies a CBC content-encryption algorithm
	/// with a 128-bit block size and an IV encoded as an octet string.
	/// </summary>
	/// <param name="algorithm">candidate algorithm OID.</param>
	/// <returns>true if the OID is a known 128-bit block CBC content-encryption algorithm.</returns>
	public static bool IsCbc128(DerObjectIdentifier algorithm) {
		return Cbc128Algs.Contains(algorithm);
	}

	static OidCatalogue() {
		CcmAlgs = new HashSet<DerObjectIdentifier>();
		GcmAlgs = new HashSet<DerObjectIdentifier>();
		Cbc128Algs = new HashSet<DerObjectIdentifier>();
		{
			CcmAlgs.Add(INistObjectIdentifiers.IdAes128Ccm);
			CcmAlgs.Add(INistObjectIdentifiers.IdAes192Ccm);
			CcmAlgs.Add(INistObjectIdentifiers.IdAes256Ccm);
			CcmAlgs.Add(INsriObjectIdentifiers.id_aria128_ccm);
			CcmAlgs.Add(INsriObjectIdentifiers.id_aria192_ccm);
			CcmAlgs.Add(INsriObjectIdentifiers.id_aria256_ccm);
			CcmAlgs.Add(IGMObjectIdentifiers.sms4_ccm);
			GcmAlgs.Add(INistObjectIdentifiers.IdAes128Gcm);
			GcmAlgs.Add(INistObjectIdentifiers.IdAes192Gcm);
			GcmAlgs.Add(INistObjectIdentifiers.IdAes256Gcm);
			GcmAlgs.Add(INsriObjectIdentifiers.id_aria128_gcm);
			GcmAlgs.Add(INsriObjectIdentifiers.id_aria192_gcm);
			GcmAlgs.Add(INsriObjectIdentifiers.id_aria256_gcm);
			GcmAlgs.Add(IGMObjectIdentifiers.sms4_gcm);
			Cbc128Algs.Add(INistObjectIdentifiers.IdAes128Cbc);
			Cbc128Algs.Add(INistObjectIdentifiers.IdAes192Cbc);
			Cbc128Algs.Add(INistObjectIdentifiers.IdAes256Cbc);
			Cbc128Algs.Add(INttObjectIdentifiers.id_camellia128_cbc);
			Cbc128Algs.Add(INttObjectIdentifiers.id_camellia192_cbc);
			Cbc128Algs.Add(INttObjectIdentifiers.id_camellia256_cbc);
			Cbc128Algs.Add(IKisaObjectIdentifiers.id_seedCBC);
			Cbc128Algs.Add(IGMObjectIdentifiers.sms4_cbc);
		}
	}
}
