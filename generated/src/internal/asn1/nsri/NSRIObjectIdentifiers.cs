namespace Org.BouncyCastle.Internal.Asn1.Nsri;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

public partial interface INsriObjectIdentifiers {
	public static readonly DerObjectIdentifier nsri = new DerObjectIdentifier("1.2.410.200046");

	public static readonly DerObjectIdentifier id_algorithm = INsriObjectIdentifiers.nsri.Branch("1");

	public static readonly DerObjectIdentifier id_sea = INsriObjectIdentifiers.id_algorithm.Branch("1");

	public static readonly DerObjectIdentifier id_pad = INsriObjectIdentifiers.id_algorithm.Branch("2");

	public static readonly DerObjectIdentifier id_pad_null = INsriObjectIdentifiers.id_algorithm.Branch("0");

	public static readonly DerObjectIdentifier id_pad_1 = INsriObjectIdentifiers.id_algorithm.Branch("1");

	public static readonly DerObjectIdentifier id_aria128_ecb = INsriObjectIdentifiers.id_sea.Branch("1");

	public static readonly DerObjectIdentifier id_aria128_cbc = INsriObjectIdentifiers.id_sea.Branch("2");

	public static readonly DerObjectIdentifier id_aria128_cfb = INsriObjectIdentifiers.id_sea.Branch("3");

	public static readonly DerObjectIdentifier id_aria128_ofb = INsriObjectIdentifiers.id_sea.Branch("4");

	public static readonly DerObjectIdentifier id_aria128_ctr = INsriObjectIdentifiers.id_sea.Branch("5");

	public static readonly DerObjectIdentifier id_aria192_ecb = INsriObjectIdentifiers.id_sea.Branch("6");

	public static readonly DerObjectIdentifier id_aria192_cbc = INsriObjectIdentifiers.id_sea.Branch("7");

	public static readonly DerObjectIdentifier id_aria192_cfb = INsriObjectIdentifiers.id_sea.Branch("8");

	public static readonly DerObjectIdentifier id_aria192_ofb = INsriObjectIdentifiers.id_sea.Branch("9");

	public static readonly DerObjectIdentifier id_aria192_ctr = INsriObjectIdentifiers.id_sea.Branch("10");

	public static readonly DerObjectIdentifier id_aria256_ecb = INsriObjectIdentifiers.id_sea.Branch("11");

	public static readonly DerObjectIdentifier id_aria256_cbc = INsriObjectIdentifiers.id_sea.Branch("12");

	public static readonly DerObjectIdentifier id_aria256_cfb = INsriObjectIdentifiers.id_sea.Branch("13");

	public static readonly DerObjectIdentifier id_aria256_ofb = INsriObjectIdentifiers.id_sea.Branch("14");

	public static readonly DerObjectIdentifier id_aria256_ctr = INsriObjectIdentifiers.id_sea.Branch("15");

	public static readonly DerObjectIdentifier id_aria128_cmac = INsriObjectIdentifiers.id_sea.Branch("21");

	public static readonly DerObjectIdentifier id_aria192_cmac = INsriObjectIdentifiers.id_sea.Branch("22");

	public static readonly DerObjectIdentifier id_aria256_cmac = INsriObjectIdentifiers.id_sea.Branch("23");

	public static readonly DerObjectIdentifier id_aria128_ocb2 = INsriObjectIdentifiers.id_sea.Branch("31");

	public static readonly DerObjectIdentifier id_aria192_ocb2 = INsriObjectIdentifiers.id_sea.Branch("32");

	public static readonly DerObjectIdentifier id_aria256_ocb2 = INsriObjectIdentifiers.id_sea.Branch("33");

	public static readonly DerObjectIdentifier id_aria128_gcm = INsriObjectIdentifiers.id_sea.Branch("34");

	public static readonly DerObjectIdentifier id_aria192_gcm = INsriObjectIdentifiers.id_sea.Branch("35");

	public static readonly DerObjectIdentifier id_aria256_gcm = INsriObjectIdentifiers.id_sea.Branch("36");

	public static readonly DerObjectIdentifier id_aria128_ccm = INsriObjectIdentifiers.id_sea.Branch("37");

	public static readonly DerObjectIdentifier id_aria192_ccm = INsriObjectIdentifiers.id_sea.Branch("38");

	public static readonly DerObjectIdentifier id_aria256_ccm = INsriObjectIdentifiers.id_sea.Branch("39");

	public static readonly DerObjectIdentifier id_aria128_kw = INsriObjectIdentifiers.id_sea.Branch("40");

	public static readonly DerObjectIdentifier id_aria192_kw = INsriObjectIdentifiers.id_sea.Branch("41");

	public static readonly DerObjectIdentifier id_aria256_kw = INsriObjectIdentifiers.id_sea.Branch("42");

	public static readonly DerObjectIdentifier id_aria128_kwp = INsriObjectIdentifiers.id_sea.Branch("43");

	public static readonly DerObjectIdentifier id_aria192_kwp = INsriObjectIdentifiers.id_sea.Branch("44");

	public static readonly DerObjectIdentifier id_aria256_kwp = INsriObjectIdentifiers.id_sea.Branch("45");
}
