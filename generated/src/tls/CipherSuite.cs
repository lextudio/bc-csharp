namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/// <summary>RFC 2246 A.5</summary>
public partial class CipherSuite {
	public static bool IsScsv(int cipherSuite) {
		switch (cipherSuite) {
		case TlsEmptyRenegotiationInfoScsv:
		case TlsFallbackScsv:
			return true;
		default:
			return false;
		}
	}

	public const int TlsNullWithNullNull = 0x0000;

	public const int TlsRsaWithNullMd5 = 0x0001;

	public const int TlsRsaWithNullSha = 0x0002;

	public const int TlsRsaExportWithRc4_40Md5 = 0x0003;

	public const int TlsRsaWithRc4_128Md5 = 0x0004;

	public const int TlsRsaWithRc4_128Sha = 0x0005;

	public const int TlsRsaExportWithRc2Cbc40Md5 = 0x0006;

	public const int TlsRsaWithIdeaCbcSha = 0x0007;

	public const int TlsRsaExportWithDes40CbcSha = 0x0008;

	public const int TlsRsaWithDesCbcSha = 0x0009;

	public const int TlsRsaWith3desEdeCbcSha = 0x000A;

	public const int TlsDhDssExportWithDes40CbcSha = 0x000B;

	public const int TlsDhDssWithDesCbcSha = 0x000C;

	public const int TlsDhDssWith3desEdeCbcSha = 0x000D;

	public const int TlsDhRsaExportWithDes40CbcSha = 0x000E;

	public const int TlsDhRsaWithDesCbcSha = 0x000F;

	public const int TlsDhRsaWith3desEdeCbcSha = 0x0010;

	public const int TlsDheDssExportWithDes40CbcSha = 0x0011;

	public const int TlsDheDssWithDesCbcSha = 0x0012;

	public const int TlsDheDssWith3desEdeCbcSha = 0x0013;

	public const int TlsDheRsaExportWithDes40CbcSha = 0x0014;

	public const int TlsDheRsaWithDesCbcSha = 0x0015;

	public const int TlsDheRsaWith3desEdeCbcSha = 0x0016;

	public const int TLS_DH_anon_EXPORT_WITH_RC4_40_MD5 = 0x0017;

	public const int TLS_DH_anon_WITH_RC4_128_MD5 = 0x0018;

	public const int TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA = 0x0019;

	public const int TLS_DH_anon_WITH_DES_CBC_SHA = 0x001A;

	public const int TLS_DH_anon_WITH_3DES_EDE_CBC_SHA = 0x001B;

	/*
	 * Note: The cipher suite values { 0x00, 0x1C } and { 0x00, 0x1D } are reserved to avoid
	 * collision with Fortezza-based cipher suites in SSL 3.
	 */
	/*
	 * RFC 3268
	 */
	public const int TlsRsaWithAes128CbcSha = 0x002F;

	public const int TlsDhDssWithAes128CbcSha = 0x0030;

	public const int TlsDhRsaWithAes128CbcSha = 0x0031;

	public const int TlsDheDssWithAes128CbcSha = 0x0032;

	public const int TlsDheRsaWithAes128CbcSha = 0x0033;

	public const int TLS_DH_anon_WITH_AES_128_CBC_SHA = 0x0034;

	public const int TlsRsaWithAes256CbcSha = 0x0035;

	public const int TlsDhDssWithAes256CbcSha = 0x0036;

	public const int TlsDhRsaWithAes256CbcSha = 0x0037;

	public const int TlsDheDssWithAes256CbcSha = 0x0038;

	public const int TlsDheRsaWithAes256CbcSha = 0x0039;

	public const int TLS_DH_anon_WITH_AES_256_CBC_SHA = 0x003A;

	/*
	 * RFC 5932
	 */
	public const int TlsRsaWithCamellia128CbcSha = 0x0041;

	public const int TlsDhDssWithCamellia128CbcSha = 0x0042;

	public const int TlsDhRsaWithCamellia128CbcSha = 0x0043;

	public const int TlsDheDssWithCamellia128CbcSha = 0x0044;

	public const int TlsDheRsaWithCamellia128CbcSha = 0x0045;

	public const int TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA = 0x0046;

	public const int TlsRsaWithCamellia256CbcSha = 0x0084;

	public const int TlsDhDssWithCamellia256CbcSha = 0x0085;

	public const int TlsDhRsaWithCamellia256CbcSha = 0x0086;

	public const int TlsDheDssWithCamellia256CbcSha = 0x0087;

	public const int TlsDheRsaWithCamellia256CbcSha = 0x0088;

	public const int TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA = 0x0089;

	public const int TlsRsaWithCamellia128CbcSha256 = 0x00BA;

	public const int TlsDhDssWithCamellia128CbcSha256 = 0x00BB;

	public const int TlsDhRsaWithCamellia128CbcSha256 = 0x00BC;

	public const int TlsDheDssWithCamellia128CbcSha256 = 0x00BD;

	public const int TlsDheRsaWithCamellia128CbcSha256 = 0x00BE;

	public const int TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA256 = 0x00BF;

	public const int TlsRsaWithCamellia256CbcSha256 = 0x00C0;

	public const int TlsDhDssWithCamellia256CbcSha256 = 0x00C1;

	public const int TlsDhRsaWithCamellia256CbcSha256 = 0x00C2;

	public const int TlsDheDssWithCamellia256CbcSha256 = 0x00C3;

	public const int TlsDheRsaWithCamellia256CbcSha256 = 0x00C4;

	public const int TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA256 = 0x00C5;

	/*
	 * RFC 4162
	 */
	public const int TlsRsaWithSeedCbcSha = 0x0096;

	public const int TlsDhDssWithSeedCbcSha = 0x0097;

	public const int TlsDhRsaWithSeedCbcSha = 0x0098;

	public const int TlsDheDssWithSeedCbcSha = 0x0099;

	public const int TlsDheRsaWithSeedCbcSha = 0x009A;

	public const int TLS_DH_anon_WITH_SEED_CBC_SHA = 0x009B;

	/*
	 * RFC 4279
	 */
	public const int TlsPskWithRc4_128Sha = 0x008A;

	public const int TlsPskWith3desEdeCbcSha = 0x008B;

	public const int TlsPskWithAes128CbcSha = 0x008C;

	public const int TlsPskWithAes256CbcSha = 0x008D;

	public const int TlsDhePskWithRc4_128Sha = 0x008E;

	public const int TlsDhePskWith3desEdeCbcSha = 0x008F;

	public const int TlsDhePskWithAes128CbcSha = 0x0090;

	public const int TlsDhePskWithAes256CbcSha = 0x0091;

	public const int TlsRsaPskWithRc4_128Sha = 0x0092;

	public const int TlsRsaPskWith3desEdeCbcSha = 0x0093;

	public const int TlsRsaPskWithAes128CbcSha = 0x0094;

	public const int TlsRsaPskWithAes256CbcSha = 0x0095;

	/*
	 * RFC 4492
	 */
	public const int TlsEcdhEcdsaWithNullSha = 0xC001;

	public const int TlsEcdhEcdsaWithRc4_128Sha = 0xC002;

	public const int TlsEcdhEcdsaWith3desEdeCbcSha = 0xC003;

	public const int TlsEcdhEcdsaWithAes128CbcSha = 0xC004;

	public const int TlsEcdhEcdsaWithAes256CbcSha = 0xC005;

	public const int TlsEcdheEcdsaWithNullSha = 0xC006;

	public const int TlsEcdheEcdsaWithRc4_128Sha = 0xC007;

	public const int TlsEcdheEcdsaWith3desEdeCbcSha = 0xC008;

	public const int TlsEcdheEcdsaWithAes128CbcSha = 0xC009;

	public const int TlsEcdheEcdsaWithAes256CbcSha = 0xC00A;

	public const int TlsEcdhRsaWithNullSha = 0xC00B;

	public const int TlsEcdhRsaWithRc4_128Sha = 0xC00C;

	public const int TlsEcdhRsaWith3desEdeCbcSha = 0xC00D;

	public const int TlsEcdhRsaWithAes128CbcSha = 0xC00E;

	public const int TlsEcdhRsaWithAes256CbcSha = 0xC00F;

	public const int TlsEcdheRsaWithNullSha = 0xC010;

	public const int TlsEcdheRsaWithRc4_128Sha = 0xC011;

	public const int TlsEcdheRsaWith3desEdeCbcSha = 0xC012;

	public const int TlsEcdheRsaWithAes128CbcSha = 0xC013;

	public const int TlsEcdheRsaWithAes256CbcSha = 0xC014;

	public const int TLS_ECDH_anon_WITH_NULL_SHA = 0xC015;

	public const int TLS_ECDH_anon_WITH_RC4_128_SHA = 0xC016;

	public const int TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA = 0xC017;

	public const int TLS_ECDH_anon_WITH_AES_128_CBC_SHA = 0xC018;

	public const int TLS_ECDH_anon_WITH_AES_256_CBC_SHA = 0xC019;

	/*
	 * RFC 4785
	 */
	public const int TlsPskWithNullSha = 0x002C;

	public const int TlsDhePskWithNullSha = 0x002D;

	public const int TlsRsaPskWithNullSha = 0x002E;

	/*
	 * RFC 5054
	 */
	public const int TlsSrpShaWith3desEdeCbcSha = 0xC01A;

	public const int TlsSrpShaRsaWith3desEdeCbcSha = 0xC01B;

	public const int TlsSrpShaDssWith3desEdeCbcSha = 0xC01C;

	public const int TlsSrpShaWithAes128CbcSha = 0xC01D;

	public const int TlsSrpShaRsaWithAes128CbcSha = 0xC01E;

	public const int TlsSrpShaDssWithAes128CbcSha = 0xC01F;

	public const int TlsSrpShaWithAes256CbcSha = 0xC020;

	public const int TlsSrpShaRsaWithAes256CbcSha = 0xC021;

	public const int TlsSrpShaDssWithAes256CbcSha = 0xC022;

	/*
	 * RFC 5246
	 */
	public const int TlsRsaWithNullSha256 = 0x003B;

	public const int TlsRsaWithAes128CbcSha256 = 0x003C;

	public const int TlsRsaWithAes256CbcSha256 = 0x003D;

	public const int TlsDhDssWithAes128CbcSha256 = 0x003E;

	public const int TlsDhRsaWithAes128CbcSha256 = 0x003F;

	public const int TlsDheDssWithAes128CbcSha256 = 0x0040;

	public const int TlsDheRsaWithAes128CbcSha256 = 0x0067;

	public const int TlsDhDssWithAes256CbcSha256 = 0x0068;

	public const int TlsDhRsaWithAes256CbcSha256 = 0x0069;

	public const int TlsDheDssWithAes256CbcSha256 = 0x006A;

	public const int TlsDheRsaWithAes256CbcSha256 = 0x006B;

	public const int TLS_DH_anon_WITH_AES_128_CBC_SHA256 = 0x006C;

	public const int TLS_DH_anon_WITH_AES_256_CBC_SHA256 = 0x006D;

	/*
	 * RFC 5288
	 */
	public const int TlsRsaWithAes128GcmSha256 = 0x009C;

	public const int TlsRsaWithAes256GcmSha384 = 0x009D;

	public const int TlsDheRsaWithAes128GcmSha256 = 0x009E;

	public const int TlsDheRsaWithAes256GcmSha384 = 0x009F;

	public const int TlsDhRsaWithAes128GcmSha256 = 0x00A0;

	public const int TlsDhRsaWithAes256GcmSha384 = 0x00A1;

	public const int TlsDheDssWithAes128GcmSha256 = 0x00A2;

	public const int TlsDheDssWithAes256GcmSha384 = 0x00A3;

	public const int TlsDhDssWithAes128GcmSha256 = 0x00A4;

	public const int TlsDhDssWithAes256GcmSha384 = 0x00A5;

	public const int TLS_DH_anon_WITH_AES_128_GCM_SHA256 = 0x00A6;

	public const int TLS_DH_anon_WITH_AES_256_GCM_SHA384 = 0x00A7;

	/*
	 * RFC 5289
	 */
	public const int TlsEcdheEcdsaWithAes128CbcSha256 = 0xC023;

	public const int TlsEcdheEcdsaWithAes256CbcSha384 = 0xC024;

	public const int TlsEcdhEcdsaWithAes128CbcSha256 = 0xC025;

	public const int TlsEcdhEcdsaWithAes256CbcSha384 = 0xC026;

	public const int TlsEcdheRsaWithAes128CbcSha256 = 0xC027;

	public const int TlsEcdheRsaWithAes256CbcSha384 = 0xC028;

	public const int TlsEcdhRsaWithAes128CbcSha256 = 0xC029;

	public const int TlsEcdhRsaWithAes256CbcSha384 = 0xC02A;

	public const int TlsEcdheEcdsaWithAes128GcmSha256 = 0xC02B;

	public const int TlsEcdheEcdsaWithAes256GcmSha384 = 0xC02C;

	public const int TlsEcdhEcdsaWithAes128GcmSha256 = 0xC02D;

	public const int TlsEcdhEcdsaWithAes256GcmSha384 = 0xC02E;

	public const int TlsEcdheRsaWithAes128GcmSha256 = 0xC02F;

	public const int TlsEcdheRsaWithAes256GcmSha384 = 0xC030;

	public const int TlsEcdhRsaWithAes128GcmSha256 = 0xC031;

	public const int TlsEcdhRsaWithAes256GcmSha384 = 0xC032;

	/*
	 * RFC 5487
	 */
	public const int TlsPskWithAes128GcmSha256 = 0x00A8;

	public const int TlsPskWithAes256GcmSha384 = 0x00A9;

	public const int TlsDhePskWithAes128GcmSha256 = 0x00AA;

	public const int TlsDhePskWithAes256GcmSha384 = 0x00AB;

	public const int TlsRsaPskWithAes128GcmSha256 = 0x00AC;

	public const int TlsRsaPskWithAes256GcmSha384 = 0x00AD;

	public const int TlsPskWithAes128CbcSha256 = 0x00AE;

	public const int TlsPskWithAes256CbcSha384 = 0x00AF;

	public const int TlsPskWithNullSha256 = 0x00B0;

	public const int TlsPskWithNullSha384 = 0x00B1;

	public const int TlsDhePskWithAes128CbcSha256 = 0x00B2;

	public const int TlsDhePskWithAes256CbcSha384 = 0x00B3;

	public const int TlsDhePskWithNullSha256 = 0x00B4;

	public const int TlsDhePskWithNullSha384 = 0x00B5;

	public const int TlsRsaPskWithAes128CbcSha256 = 0x00B6;

	public const int TlsRsaPskWithAes256CbcSha384 = 0x00B7;

	public const int TlsRsaPskWithNullSha256 = 0x00B8;

	public const int TlsRsaPskWithNullSha384 = 0x00B9;

	/*
	 * RFC 5489
	 */
	public const int TlsEcdhePskWithRc4_128Sha = 0xC033;

	public const int TlsEcdhePskWith3desEdeCbcSha = 0xC034;

	public const int TlsEcdhePskWithAes128CbcSha = 0xC035;

	public const int TlsEcdhePskWithAes256CbcSha = 0xC036;

	public const int TlsEcdhePskWithAes128CbcSha256 = 0xC037;

	public const int TlsEcdhePskWithAes256CbcSha384 = 0xC038;

	public const int TlsEcdhePskWithNullSha = 0xC039;

	public const int TlsEcdhePskWithNullSha256 = 0xC03A;

	public const int TlsEcdhePskWithNullSha384 = 0xC03B;

	/*
	 * RFC 5746
	 */
	public const int TlsEmptyRenegotiationInfoScsv = 0x00FF;

	/*
	 * RFC 6209
	 */
	public const int TlsRsaWithAria128CbcSha256 = 0xC03C;

	public const int TlsRsaWithAria256CbcSha384 = 0xC03D;

	public const int TlsDhDssWithAria128CbcSha256 = 0xC03E;

	public const int TlsDhDssWithAria256CbcSha384 = 0xC03F;

	public const int TlsDhRsaWithAria128CbcSha256 = 0xC040;

	public const int TlsDhRsaWithAria256CbcSha384 = 0xC041;

	public const int TlsDheDssWithAria128CbcSha256 = 0xC042;

	public const int TlsDheDssWithAria256CbcSha384 = 0xC043;

	public const int TlsDheRsaWithAria128CbcSha256 = 0xC044;

	public const int TlsDheRsaWithAria256CbcSha384 = 0xC045;

	public const int TLS_DH_anon_WITH_ARIA_128_CBC_SHA256 = 0xC046;

	public const int TLS_DH_anon_WITH_ARIA_256_CBC_SHA384 = 0xC047;

	public const int TlsEcdheEcdsaWithAria128CbcSha256 = 0xC048;

	public const int TlsEcdheEcdsaWithAria256CbcSha384 = 0xC049;

	public const int TlsEcdhEcdsaWithAria128CbcSha256 = 0xC04A;

	public const int TlsEcdhEcdsaWithAria256CbcSha384 = 0xC04B;

	public const int TlsEcdheRsaWithAria128CbcSha256 = 0xC04C;

	public const int TlsEcdheRsaWithAria256CbcSha384 = 0xC04D;

	public const int TlsEcdhRsaWithAria128CbcSha256 = 0xC04E;

	public const int TlsEcdhRsaWithAria256CbcSha384 = 0xC04F;

	public const int TlsRsaWithAria128GcmSha256 = 0xC050;

	public const int TlsRsaWithAria256GcmSha384 = 0xC051;

	public const int TlsDheRsaWithAria128GcmSha256 = 0xC052;

	public const int TlsDheRsaWithAria256GcmSha384 = 0xC053;

	public const int TlsDhRsaWithAria128GcmSha256 = 0xC054;

	public const int TlsDhRsaWithAria256GcmSha384 = 0xC055;

	public const int TlsDheDssWithAria128GcmSha256 = 0xC056;

	public const int TlsDheDssWithAria256GcmSha384 = 0xC057;

	public const int TlsDhDssWithAria128GcmSha256 = 0xC058;

	public const int TlsDhDssWithAria256GcmSha384 = 0xC059;

	public const int TLS_DH_anon_WITH_ARIA_128_GCM_SHA256 = 0xC05A;

	public const int TLS_DH_anon_WITH_ARIA_256_GCM_SHA384 = 0xC05B;

	public const int TlsEcdheEcdsaWithAria128GcmSha256 = 0xC05C;

	public const int TlsEcdheEcdsaWithAria256GcmSha384 = 0xC05D;

	public const int TlsEcdhEcdsaWithAria128GcmSha256 = 0xC05E;

	public const int TlsEcdhEcdsaWithAria256GcmSha384 = 0xC05F;

	public const int TlsEcdheRsaWithAria128GcmSha256 = 0xC060;

	public const int TlsEcdheRsaWithAria256GcmSha384 = 0xC061;

	public const int TlsEcdhRsaWithAria128GcmSha256 = 0xC062;

	public const int TlsEcdhRsaWithAria256GcmSha384 = 0xC063;

	public const int TlsPskWithAria128CbcSha256 = 0xC064;

	public const int TlsPskWithAria256CbcSha384 = 0xC065;

	public const int TlsDhePskWithAria128CbcSha256 = 0xC066;

	public const int TlsDhePskWithAria256CbcSha384 = 0xC067;

	public const int TlsRsaPskWithAria128CbcSha256 = 0xC068;

	public const int TlsRsaPskWithAria256CbcSha384 = 0xC069;

	public const int TlsPskWithAria128GcmSha256 = 0xC06A;

	public const int TlsPskWithAria256GcmSha384 = 0xC06B;

	public const int TlsDhePskWithAria128GcmSha256 = 0xC06C;

	public const int TlsDhePskWithAria256GcmSha384 = 0xC06D;

	public const int TlsRsaPskWithAria128GcmSha256 = 0xC06E;

	public const int TlsRsaPskWithAria256GcmSha384 = 0xC06F;

	public const int TlsEcdhePskWithAria128CbcSha256 = 0xC070;

	public const int TlsEcdhePskWithAria256CbcSha384 = 0xC071;

	/*
	 * RFC 6367
	 */
	public const int TlsEcdheEcdsaWithCamellia128CbcSha256 = 0xC072;

	public const int TlsEcdheEcdsaWithCamellia256CbcSha384 = 0xC073;

	public const int TlsEcdhEcdsaWithCamellia128CbcSha256 = 0xC074;

	public const int TlsEcdhEcdsaWithCamellia256CbcSha384 = 0xC075;

	public const int TlsEcdheRsaWithCamellia128CbcSha256 = 0xC076;

	public const int TlsEcdheRsaWithCamellia256CbcSha384 = 0xC077;

	public const int TlsEcdhRsaWithCamellia128CbcSha256 = 0xC078;

	public const int TlsEcdhRsaWithCamellia256CbcSha384 = 0xC079;

	public const int TlsRsaWithCamellia128GcmSha256 = 0xC07A;

	public const int TlsRsaWithCamellia256GcmSha384 = 0xC07B;

	public const int TlsDheRsaWithCamellia128GcmSha256 = 0xC07C;

	public const int TlsDheRsaWithCamellia256GcmSha384 = 0xC07D;

	public const int TlsDhRsaWithCamellia128GcmSha256 = 0xC07E;

	public const int TlsDhRsaWithCamellia256GcmSha384 = 0xC07F;

	public const int TlsDheDssWithCamellia128GcmSha256 = 0xC080;

	public const int TlsDheDssWithCamellia256GcmSha384 = 0xC081;

	public const int TlsDhDssWithCamellia128GcmSha256 = 0xC082;

	public const int TlsDhDssWithCamellia256GcmSha384 = 0xC083;

	public const int TLS_DH_anon_WITH_CAMELLIA_128_GCM_SHA256 = 0xC084;

	public const int TLS_DH_anon_WITH_CAMELLIA_256_GCM_SHA384 = 0xC085;

	public const int TlsEcdheEcdsaWithCamellia128GcmSha256 = 0xC086;

	public const int TlsEcdheEcdsaWithCamellia256GcmSha384 = 0xC087;

	public const int TlsEcdhEcdsaWithCamellia128GcmSha256 = 0xC088;

	public const int TlsEcdhEcdsaWithCamellia256GcmSha384 = 0xC089;

	public const int TlsEcdheRsaWithCamellia128GcmSha256 = 0xC08A;

	public const int TlsEcdheRsaWithCamellia256GcmSha384 = 0xC08B;

	public const int TlsEcdhRsaWithCamellia128GcmSha256 = 0xC08C;

	public const int TlsEcdhRsaWithCamellia256GcmSha384 = 0xC08D;

	public const int TlsPskWithCamellia128GcmSha256 = 0xC08E;

	public const int TlsPskWithCamellia256GcmSha384 = 0xC08F;

	public const int TlsDhePskWithCamellia128GcmSha256 = 0xC090;

	public const int TlsDhePskWithCamellia256GcmSha384 = 0xC091;

	public const int TlsRsaPskWithCamellia128GcmSha256 = 0xC092;

	public const int TlsRsaPskWithCamellia256GcmSha384 = 0xC093;

	public const int TlsPskWithCamellia128CbcSha256 = 0xC094;

	public const int TlsPskWithCamellia256CbcSha384 = 0xC095;

	public const int TlsDhePskWithCamellia128CbcSha256 = 0xC096;

	public const int TlsDhePskWithCamellia256CbcSha384 = 0xC097;

	public const int TlsRsaPskWithCamellia128CbcSha256 = 0xC098;

	public const int TlsRsaPskWithCamellia256CbcSha384 = 0xC099;

	public const int TlsEcdhePskWithCamellia128CbcSha256 = 0xC09A;

	public const int TlsEcdhePskWithCamellia256CbcSha384 = 0xC09B;

	/*
	 * RFC 6655
	 */
	public const int TlsRsaWithAes128Ccm = 0xC09C;

	public const int TlsRsaWithAes256Ccm = 0xC09D;

	public const int TlsDheRsaWithAes128Ccm = 0xC09E;

	public const int TlsDheRsaWithAes256Ccm = 0xC09F;

	public const int TlsRsaWithAes128Ccm8 = 0xC0A0;

	public const int TlsRsaWithAes256Ccm8 = 0xC0A1;

	public const int TlsDheRsaWithAes128Ccm8 = 0xC0A2;

	public const int TlsDheRsaWithAes256Ccm8 = 0xC0A3;

	public const int TlsPskWithAes128Ccm = 0xC0A4;

	public const int TlsPskWithAes256Ccm = 0xC0A5;

	public const int TlsDhePskWithAes128Ccm = 0xC0A6;

	public const int TlsDhePskWithAes256Ccm = 0xC0A7;

	public const int TlsPskWithAes128Ccm8 = 0xC0A8;

	public const int TlsPskWithAes256Ccm8 = 0xC0A9;

	public const int TlsPskDheWithAes128Ccm8 = 0xC0AA;

	public const int TlsPskDheWithAes256Ccm8 = 0xC0AB;

	/*
	 * RFC 7251
	 */
	public const int TlsEcdheEcdsaWithAes128Ccm = 0xC0AC;

	public const int TlsEcdheEcdsaWithAes256Ccm = 0xC0AD;

	public const int TlsEcdheEcdsaWithAes128Ccm8 = 0xC0AE;

	public const int TlsEcdheEcdsaWithAes256Ccm8 = 0xC0AF;

	/*
	 * RFC 7507
	 */
	public const int TlsFallbackScsv = 0x5600;

	/*
	 * RFC 7905
	 */
	public const int TlsEcdheRsaWithChacha20Poly1305Sha256 = 0xCCA8;

	public const int TlsEcdheEcdsaWithChacha20Poly1305Sha256 = 0xCCA9;

	public const int TlsDheRsaWithChacha20Poly1305Sha256 = 0xCCAA;

	public const int TlsPskWithChacha20Poly1305Sha256 = 0xCCAB;

	public const int TlsEcdhePskWithChacha20Poly1305Sha256 = 0xCCAC;

	public const int TlsDhePskWithChacha20Poly1305Sha256 = 0xCCAD;

	public const int TlsRsaPskWithChacha20Poly1305Sha256 = 0xCCAE;

	/*
	 * RFC 8442
	 */
	public const int TlsEcdhePskWithAes128GcmSha256 = 0xD001;

	public const int TlsEcdhePskWithAes256GcmSha384 = 0xD002;

	public const int TlsEcdhePskWithAes128Ccm8Sha256 = 0xD003;

	public const int TlsEcdhePskWithAes128CcmSha256 = 0xD005;

	/*
	 * TLS 1.3 Section
	 *
	 * Although TLS 1.3 uses the same cipher suite space as previous versions of TLS, TLS 1.3 cipher
	 * suites are defined differently, only specifying the symmetric ciphers, and cannot be used for
	 * TLS 1.2. Similarly, cipher suites for TLS 1.2 and lower cannot be used with TLS 1.3.
	 */
	/*
	 * RFC 8446
	 */
	public const int TlsAes128GcmSha256 = 0x1301;

	public const int TlsAes256GcmSha384 = 0x1302;

	public const int TlsChacha20Poly1305Sha256 = 0x1303;

	public const int TlsAes128CcmSha256 = 0x1304;

	public const int TlsAes128Ccm8Sha256 = 0x1305;

	/*
	 * RFC 8998
	 */
	public const int TlsSm4GcmSm3 = 0x00C6;

	public const int TlsSm4CcmSm3 = 0x00C7;

	/*
	 * RFC 9150
	 */
	public const int TlsSha256Sha256 = 0xC0B4;

	public const int TlsSha384Sha384 = 0xC0B5;

	/*
	 * RFC 9189
	 */
	public const int TlsGostr341112_256WithKuznyechikCtrOmac = 0xC100;

	public const int TlsGostr341112_256WithMagmaCtrOmac = 0xC101;

	public const int TlsGostr341112_256With28147CntImit = 0xC102;
}
