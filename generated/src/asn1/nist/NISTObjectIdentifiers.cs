namespace Org.BouncyCastle.Asn1.Nist;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/// <summary>
/// NIST:
///     iso/itu(2) joint-assign(16) us(840) organization(1) gov(101) csor(3)
/// </summary>
public partial interface INistObjectIdentifiers {
	//
	// nistalgorithms(4)
	//
	/// <summary>2.16.840.1.101.3.4 -- algorithms</summary>
	public static readonly DerObjectIdentifier NistAlgorithm = new DerObjectIdentifier("2.16.840.1.101.3.4");

	/// <summary>2.16.840.1.101.3.4.2</summary>
	public static readonly DerObjectIdentifier HashAlgs = INistObjectIdentifiers.NistAlgorithm.Branch("2");

	/// <summary>2.16.840.1.101.3.4.2.1</summary>
	public static readonly DerObjectIdentifier IdSha256 = INistObjectIdentifiers.HashAlgs.Branch("1");

	/// <summary>2.16.840.1.101.3.4.2.2</summary>
	public static readonly DerObjectIdentifier IdSha384 = INistObjectIdentifiers.HashAlgs.Branch("2");

	/// <summary>2.16.840.1.101.3.4.2.3</summary>
	public static readonly DerObjectIdentifier IdSha512 = INistObjectIdentifiers.HashAlgs.Branch("3");

	/// <summary>2.16.840.1.101.3.4.2.4</summary>
	public static readonly DerObjectIdentifier IdSha224 = INistObjectIdentifiers.HashAlgs.Branch("4");

	/// <summary>2.16.840.1.101.3.4.2.5</summary>
	public static readonly DerObjectIdentifier IdSha512_224 = INistObjectIdentifiers.HashAlgs.Branch("5");

	/// <summary>2.16.840.1.101.3.4.2.6</summary>
	public static readonly DerObjectIdentifier IdSha512_256 = INistObjectIdentifiers.HashAlgs.Branch("6");

	/// <summary>2.16.840.1.101.3.4.2.7</summary>
	public static readonly DerObjectIdentifier IdSha3_224 = INistObjectIdentifiers.HashAlgs.Branch("7");

	/// <summary>2.16.840.1.101.3.4.2.8</summary>
	public static readonly DerObjectIdentifier IdSha3_256 = INistObjectIdentifiers.HashAlgs.Branch("8");

	/// <summary>2.16.840.1.101.3.4.2.9</summary>
	public static readonly DerObjectIdentifier IdSha3_384 = INistObjectIdentifiers.HashAlgs.Branch("9");

	/// <summary>2.16.840.1.101.3.4.2.10</summary>
	public static readonly DerObjectIdentifier IdSha3_512 = INistObjectIdentifiers.HashAlgs.Branch("10");

	/// <summary>2.16.840.1.101.3.4.2.11</summary>
	public static readonly DerObjectIdentifier IdShake128 = INistObjectIdentifiers.HashAlgs.Branch("11");

	/// <summary>2.16.840.1.101.3.4.2.12</summary>
	public static readonly DerObjectIdentifier IdShake256 = INistObjectIdentifiers.HashAlgs.Branch("12");

	/// <summary>2.16.840.1.101.3.4.2.13</summary>
	public static readonly DerObjectIdentifier IdHMacWithSha3_224 = INistObjectIdentifiers.HashAlgs.Branch("13");

	/// <summary>2.16.840.1.101.3.4.2.14</summary>
	public static readonly DerObjectIdentifier IdHMacWithSha3_256 = INistObjectIdentifiers.HashAlgs.Branch("14");

	/// <summary>2.16.840.1.101.3.4.2.15</summary>
	public static readonly DerObjectIdentifier IdHMacWithSha3_384 = INistObjectIdentifiers.HashAlgs.Branch("15");

	/// <summary>2.16.840.1.101.3.4.2.16</summary>
	public static readonly DerObjectIdentifier IdHMacWithSha3_512 = INistObjectIdentifiers.HashAlgs.Branch("16");

	/// <summary>2.16.840.1.101.3.4.2.17</summary>
	public static readonly DerObjectIdentifier IdShake128Len = INistObjectIdentifiers.HashAlgs.Branch("17");

	/// <summary>2.16.840.1.101.3.4.2.18</summary>
	public static readonly DerObjectIdentifier IdShake256Len = INistObjectIdentifiers.HashAlgs.Branch("18");

	/// <summary>2.16.840.1.101.3.4.2.19</summary>
	public static readonly DerObjectIdentifier IdKmacWithShake128 = INistObjectIdentifiers.HashAlgs.Branch("19");

	/// <summary>2.16.840.1.101.3.4.2.20</summary>
	public static readonly DerObjectIdentifier IdKmacWithShake256 = INistObjectIdentifiers.HashAlgs.Branch("20");

	/// <summary>2.16.840.1.101.3.4.2.21</summary>
	public static readonly DerObjectIdentifier IdKmac128 = INistObjectIdentifiers.HashAlgs.Branch("21");

	/// <summary>2.16.840.1.101.3.4.2.22</summary>
	public static readonly DerObjectIdentifier IdKmac256 = INistObjectIdentifiers.HashAlgs.Branch("22");

	/// <summary>2.16.840.1.101.3.4.1</summary>
	public static readonly DerObjectIdentifier Aes = INistObjectIdentifiers.NistAlgorithm.Branch("1");

	/// <summary>2.16.840.1.101.3.4.1.1</summary>
	public static readonly DerObjectIdentifier IdAes128Ecb = INistObjectIdentifiers.Aes.Branch("1");

	/// <summary>2.16.840.1.101.3.4.1.2</summary>
	public static readonly DerObjectIdentifier IdAes128Cbc = INistObjectIdentifiers.Aes.Branch("2");

	/// <summary>2.16.840.1.101.3.4.1.3</summary>
	public static readonly DerObjectIdentifier IdAes128Ofb = INistObjectIdentifiers.Aes.Branch("3");

	/// <summary>2.16.840.1.101.3.4.1.4</summary>
	public static readonly DerObjectIdentifier IdAes128Cfb = INistObjectIdentifiers.Aes.Branch("4");

	/// <summary>2.16.840.1.101.3.4.1.5</summary>
	public static readonly DerObjectIdentifier IdAes128Wrap = INistObjectIdentifiers.Aes.Branch("5");

	/// <summary>2.16.840.1.101.3.4.1.6</summary>
	public static readonly DerObjectIdentifier IdAes128Gcm = INistObjectIdentifiers.Aes.Branch("6");

	/// <summary>2.16.840.1.101.3.4.1.7</summary>
	public static readonly DerObjectIdentifier IdAes128Ccm = INistObjectIdentifiers.Aes.Branch("7");

	/// <summary>2.16.840.1.101.3.4.1.8</summary>
	public static readonly DerObjectIdentifier IdAes128WrapPad = INistObjectIdentifiers.Aes.Branch("8");

	/// <summary>2.16.840.1.101.3.4.1.9</summary>
	public static readonly DerObjectIdentifier IdAes128GMac = INistObjectIdentifiers.Aes.Branch("9");

	/// <summary>2.16.840.1.101.3.4.1.21</summary>
	public static readonly DerObjectIdentifier IdAes192Ecb = INistObjectIdentifiers.Aes.Branch("21");

	/// <summary>2.16.840.1.101.3.4.1.22</summary>
	public static readonly DerObjectIdentifier IdAes192Cbc = INistObjectIdentifiers.Aes.Branch("22");

	/// <summary>2.16.840.1.101.3.4.1.23</summary>
	public static readonly DerObjectIdentifier IdAes192Ofb = INistObjectIdentifiers.Aes.Branch("23");

	/// <summary>2.16.840.1.101.3.4.1.24</summary>
	public static readonly DerObjectIdentifier IdAes192Cfb = INistObjectIdentifiers.Aes.Branch("24");

	/// <summary>2.16.840.1.101.3.4.1.25</summary>
	public static readonly DerObjectIdentifier IdAes192Wrap = INistObjectIdentifiers.Aes.Branch("25");

	/// <summary>2.16.840.1.101.3.4.1.26</summary>
	public static readonly DerObjectIdentifier IdAes192Gcm = INistObjectIdentifiers.Aes.Branch("26");

	/// <summary>2.16.840.1.101.3.4.1.27</summary>
	public static readonly DerObjectIdentifier IdAes192Ccm = INistObjectIdentifiers.Aes.Branch("27");

	/// <summary>2.16.840.1.101.3.4.1.28</summary>
	public static readonly DerObjectIdentifier IdAes192WrapPad = INistObjectIdentifiers.Aes.Branch("28");

	/// <summary>2.16.840.1.101.3.4.1.29</summary>
	public static readonly DerObjectIdentifier IdAes192GMac = INistObjectIdentifiers.Aes.Branch("29");

	/// <summary>2.16.840.1.101.3.4.1.41</summary>
	public static readonly DerObjectIdentifier IdAes256Ecb = INistObjectIdentifiers.Aes.Branch("41");

	/// <summary>2.16.840.1.101.3.4.1.42</summary>
	public static readonly DerObjectIdentifier IdAes256Cbc = INistObjectIdentifiers.Aes.Branch("42");

	/// <summary>2.16.840.1.101.3.4.1.43</summary>
	public static readonly DerObjectIdentifier IdAes256Ofb = INistObjectIdentifiers.Aes.Branch("43");

	/// <summary>2.16.840.1.101.3.4.1.44</summary>
	public static readonly DerObjectIdentifier IdAes256Cfb = INistObjectIdentifiers.Aes.Branch("44");

	/// <summary>2.16.840.1.101.3.4.1.45</summary>
	public static readonly DerObjectIdentifier IdAes256Wrap = INistObjectIdentifiers.Aes.Branch("45");

	/// <summary>2.16.840.1.101.3.4.1.46</summary>
	public static readonly DerObjectIdentifier IdAes256Gcm = INistObjectIdentifiers.Aes.Branch("46");

	/// <summary>2.16.840.1.101.3.4.1.47</summary>
	public static readonly DerObjectIdentifier IdAes256Ccm = INistObjectIdentifiers.Aes.Branch("47");

	/// <summary>2.16.840.1.101.3.4.1.48</summary>
	public static readonly DerObjectIdentifier IdAes256WrapPad = INistObjectIdentifiers.Aes.Branch("48");

	/// <summary>2.16.840.1.101.3.4.1.49</summary>
	public static readonly DerObjectIdentifier IdAes256GMac = INistObjectIdentifiers.Aes.Branch("49");

	//
	// signatures
	//
	/// <summary>2.16.840.1.101.3.4.3</summary>
	public static readonly DerObjectIdentifier SigAlgs = INistObjectIdentifiers.NistAlgorithm.Branch("3");

	public static readonly DerObjectIdentifier IdDsaWithSha2 = INistObjectIdentifiers.SigAlgs;

	/// <summary>2.16.840.1.101.3.4.3.1</summary>
	public static readonly DerObjectIdentifier DsaWithSha224 = INistObjectIdentifiers.SigAlgs.Branch("1");

	/// <summary>2.16.840.1.101.3.4.3.2</summary>
	public static readonly DerObjectIdentifier DsaWithSha256 = INistObjectIdentifiers.SigAlgs.Branch("2");

	/// <summary>2.16.840.1.101.3.4.3.3</summary>
	public static readonly DerObjectIdentifier DsaWithSha384 = INistObjectIdentifiers.SigAlgs.Branch("3");

	/// <summary>2.16.840.1.101.3.4.3.4</summary>
	public static readonly DerObjectIdentifier DsaWithSha512 = INistObjectIdentifiers.SigAlgs.Branch("4");

	/// <summary>2.16.840.1.101.3.4.3.5</summary>
	public static readonly DerObjectIdentifier IdDsaWithSha3_224 = INistObjectIdentifiers.SigAlgs.Branch("5");

	/// <summary>2.16.840.1.101.3.4.3.6</summary>
	public static readonly DerObjectIdentifier IdDsaWithSha3_256 = INistObjectIdentifiers.SigAlgs.Branch("6");

	/// <summary>2.16.840.1.101.3.4.3.7</summary>
	public static readonly DerObjectIdentifier IdDsaWithSha3_384 = INistObjectIdentifiers.SigAlgs.Branch("7");

	/// <summary>2.16.840.1.101.3.4.3.8</summary>
	public static readonly DerObjectIdentifier IdDsaWithSha3_512 = INistObjectIdentifiers.SigAlgs.Branch("8");

	// ECDSA with SHA-3
	/// <summary>2.16.840.1.101.3.4.3.9</summary>
	public static readonly DerObjectIdentifier IdEcdsaWithSha3_224 = INistObjectIdentifiers.SigAlgs.Branch("9");

	/// <summary>2.16.840.1.101.3.4.3.10</summary>
	public static readonly DerObjectIdentifier IdEcdsaWithSha3_256 = INistObjectIdentifiers.SigAlgs.Branch("10");

	/// <summary>2.16.840.1.101.3.4.3.11</summary>
	public static readonly DerObjectIdentifier IdEcdsaWithSha3_384 = INistObjectIdentifiers.SigAlgs.Branch("11");

	/// <summary>2.16.840.1.101.3.4.3.12</summary>
	public static readonly DerObjectIdentifier IdEcdsaWithSha3_512 = INistObjectIdentifiers.SigAlgs.Branch("12");

	// RSA PKCS #1 v1.5 Signature with SHA-3 family.
	/// <summary>2.16.840.1.101.3.4.3.13</summary>
	public static readonly DerObjectIdentifier IdRsassaPkcs1V15WithSha3_224 = INistObjectIdentifiers.SigAlgs.Branch("13");

	/// <summary>2.16.840.1.101.3.4.3.14</summary>
	public static readonly DerObjectIdentifier IdRsassaPkcs1V15WithSha3_256 = INistObjectIdentifiers.SigAlgs.Branch("14");

	/// <summary>2.16.840.1.101.3.4.3.15</summary>
	public static readonly DerObjectIdentifier IdRsassaPkcs1V15WithSha3_384 = INistObjectIdentifiers.SigAlgs.Branch("15");

	/// <summary>2.16.840.1.101.3.4.3.16</summary>
	public static readonly DerObjectIdentifier IdRsassaPkcs1V15WithSha3_512 = INistObjectIdentifiers.SigAlgs.Branch("16");

	// "pure" ML-DSA
	/// <summary>2.16.840.1.101.3.4.3.17</summary>
	public static readonly DerObjectIdentifier id_ml_dsa_44 = INistObjectIdentifiers.SigAlgs.Branch("17");

	/// <summary>2.16.840.1.101.3.4.3.18</summary>
	public static readonly DerObjectIdentifier id_ml_dsa_65 = INistObjectIdentifiers.SigAlgs.Branch("18");

	/// <summary>2.16.840.1.101.3.4.3.19</summary>
	public static readonly DerObjectIdentifier id_ml_dsa_87 = INistObjectIdentifiers.SigAlgs.Branch("19");

	// "pre-hash" ML-DSA
	/// <summary>2.16.840.1.101.3.4.3.32</summary>
	public static readonly DerObjectIdentifier id_hash_ml_dsa_44_with_sha512 = INistObjectIdentifiers.SigAlgs.Branch("32");

	/// <summary>2.16.840.1.101.3.4.3.33</summary>
	public static readonly DerObjectIdentifier id_hash_ml_dsa_65_with_sha512 = INistObjectIdentifiers.SigAlgs.Branch("33");

	/// <summary>2.16.840.1.101.3.4.3.34</summary>
	public static readonly DerObjectIdentifier id_hash_ml_dsa_87_with_sha512 = INistObjectIdentifiers.SigAlgs.Branch("34");

	// "pure" SLH-DSA
	/// <summary>2.16.840.1.101.3.4.3.20</summary>
	public static readonly DerObjectIdentifier id_slh_dsa_sha2_128s = INistObjectIdentifiers.SigAlgs.Branch("20");

	/// <summary>2.16.840.1.101.3.4.3.21</summary>
	public static readonly DerObjectIdentifier id_slh_dsa_sha2_128f = INistObjectIdentifiers.SigAlgs.Branch("21");

	/// <summary>2.16.840.1.101.3.4.3.22</summary>
	public static readonly DerObjectIdentifier id_slh_dsa_sha2_192s = INistObjectIdentifiers.SigAlgs.Branch("22");

	/// <summary>2.16.840.1.101.3.4.3.23</summary>
	public static readonly DerObjectIdentifier id_slh_dsa_sha2_192f = INistObjectIdentifiers.SigAlgs.Branch("23");

	/// <summary>2.16.840.1.101.3.4.3.24</summary>
	public static readonly DerObjectIdentifier id_slh_dsa_sha2_256s = INistObjectIdentifiers.SigAlgs.Branch("24");

	/// <summary>2.16.840.1.101.3.4.3.25</summary>
	public static readonly DerObjectIdentifier id_slh_dsa_sha2_256f = INistObjectIdentifiers.SigAlgs.Branch("25");

	/// <summary>2.16.840.1.101.3.4.3.26</summary>
	public static readonly DerObjectIdentifier id_slh_dsa_shake_128s = INistObjectIdentifiers.SigAlgs.Branch("26");

	/// <summary>2.16.840.1.101.3.4.3.27</summary>
	public static readonly DerObjectIdentifier id_slh_dsa_shake_128f = INistObjectIdentifiers.SigAlgs.Branch("27");

	/// <summary>2.16.840.1.101.3.4.3.28</summary>
	public static readonly DerObjectIdentifier id_slh_dsa_shake_192s = INistObjectIdentifiers.SigAlgs.Branch("28");

	/// <summary>2.16.840.1.101.3.4.3.29</summary>
	public static readonly DerObjectIdentifier id_slh_dsa_shake_192f = INistObjectIdentifiers.SigAlgs.Branch("29");

	/// <summary>2.16.840.1.101.3.4.3.30</summary>
	public static readonly DerObjectIdentifier id_slh_dsa_shake_256s = INistObjectIdentifiers.SigAlgs.Branch("30");

	/// <summary>2.16.840.1.101.3.4.3.31</summary>
	public static readonly DerObjectIdentifier id_slh_dsa_shake_256f = INistObjectIdentifiers.SigAlgs.Branch("31");

	// "pre-hash" SLH-DSA
	/// <summary>2.16.840.1.101.3.4.3.35</summary>
	public static readonly DerObjectIdentifier id_hash_slh_dsa_sha2_128s_with_sha256 = INistObjectIdentifiers.SigAlgs.Branch("35");

	/// <summary>2.16.840.1.101.3.4.3.36</summary>
	public static readonly DerObjectIdentifier id_hash_slh_dsa_sha2_128f_with_sha256 = INistObjectIdentifiers.SigAlgs.Branch("36");

	/// <summary>2.16.840.1.101.3.4.3.37</summary>
	public static readonly DerObjectIdentifier id_hash_slh_dsa_sha2_192s_with_sha512 = INistObjectIdentifiers.SigAlgs.Branch("37");

	/// <summary>2.16.840.1.101.3.4.3.38</summary>
	public static readonly DerObjectIdentifier id_hash_slh_dsa_sha2_192f_with_sha512 = INistObjectIdentifiers.SigAlgs.Branch("38");

	/// <summary>2.16.840.1.101.3.4.3.39</summary>
	public static readonly DerObjectIdentifier id_hash_slh_dsa_sha2_256s_with_sha512 = INistObjectIdentifiers.SigAlgs.Branch("39");

	/// <summary>2.16.840.1.101.3.4.3.40</summary>
	public static readonly DerObjectIdentifier id_hash_slh_dsa_sha2_256f_with_sha512 = INistObjectIdentifiers.SigAlgs.Branch("40");

	/// <summary>2.16.840.1.101.3.4.3.41</summary>
	public static readonly DerObjectIdentifier id_hash_slh_dsa_shake_128s_with_shake128 = INistObjectIdentifiers.SigAlgs.Branch("41");

	/// <summary>2.16.840.1.101.3.4.3.42</summary>
	public static readonly DerObjectIdentifier id_hash_slh_dsa_shake_128f_with_shake128 = INistObjectIdentifiers.SigAlgs.Branch("42");

	/// <summary>2.16.840.1.101.3.4.3.43</summary>
	public static readonly DerObjectIdentifier id_hash_slh_dsa_shake_192s_with_shake256 = INistObjectIdentifiers.SigAlgs.Branch("43");

	/// <summary>2.16.840.1.101.3.4.3.44</summary>
	public static readonly DerObjectIdentifier id_hash_slh_dsa_shake_192f_with_shake256 = INistObjectIdentifiers.SigAlgs.Branch("44");

	/// <summary>2.16.840.1.101.3.4.3.45</summary>
	public static readonly DerObjectIdentifier id_hash_slh_dsa_shake_256s_with_shake256 = INistObjectIdentifiers.SigAlgs.Branch("45");

	/// <summary>2.16.840.1.101.3.4.3.46</summary>
	public static readonly DerObjectIdentifier id_hash_slh_dsa_shake_256f_with_shake256 = INistObjectIdentifiers.SigAlgs.Branch("46");

	//
	// KEMs - Key-Establishment Mechanisms
	//
	/// <summary>2.16.840.1.101.3.4.4</summary>
	public static readonly DerObjectIdentifier kems = INistObjectIdentifiers.NistAlgorithm.Branch("4");

	// ML-KEM
	/// <summary>2.16.840.1.101.3.4.4.1</summary>
	public static readonly DerObjectIdentifier id_alg_ml_kem_512 = INistObjectIdentifiers.kems.Branch("1");

	/// <summary>2.16.840.1.101.3.4.4.2</summary>
	public static readonly DerObjectIdentifier id_alg_ml_kem_768 = INistObjectIdentifiers.kems.Branch("2");

	/// <summary>2.16.840.1.101.3.4.4.3</summary>
	public static readonly DerObjectIdentifier id_alg_ml_kem_1024 = INistObjectIdentifiers.kems.Branch("3");
}
