namespace Org.BouncyCastle.Crypto.EC;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CryptlibObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Cryptlib.CryptlibObjectIdentifiers;
using Curve25519 = Org.BouncyCastle.Math.EC.Custom.Djb.Curve25519;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using IGMObjectIdentifiers = Org.BouncyCastle.Asn1.GM.IGMObjectIdentifiers;
using GlvTypeBEndomorphism = Org.BouncyCastle.Math.EC.Endo.GlvTypeBEndomorphism;
using GlvTypeBParameters = Org.BouncyCastle.Math.EC.Endo.GlvTypeBParameters;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;
using SM2P256V1Curve = Org.BouncyCastle.Math.EC.Custom.GM.SM2P256V1Curve;
using ScalarSplitParameters = Org.BouncyCastle.Math.EC.Endo.ScalarSplitParameters;
using ISecObjectIdentifiers = Org.BouncyCastle.Asn1.Sec.ISecObjectIdentifiers;
using SecP128R1Curve = Org.BouncyCastle.Math.EC.Custom.Sec.SecP128R1Curve;
using SecP160K1Curve = Org.BouncyCastle.Math.EC.Custom.Sec.SecP160K1Curve;
using SecP160R1Curve = Org.BouncyCastle.Math.EC.Custom.Sec.SecP160R1Curve;
using SecP160R2Curve = Org.BouncyCastle.Math.EC.Custom.Sec.SecP160R2Curve;
using SecP192K1Curve = Org.BouncyCastle.Math.EC.Custom.Sec.SecP192K1Curve;
using SecP192R1Curve = Org.BouncyCastle.Math.EC.Custom.Sec.SecP192R1Curve;
using SecP224K1Curve = Org.BouncyCastle.Math.EC.Custom.Sec.SecP224K1Curve;
using SecP224R1Curve = Org.BouncyCastle.Math.EC.Custom.Sec.SecP224R1Curve;
using SecP256K1Curve = Org.BouncyCastle.Math.EC.Custom.Sec.SecP256K1Curve;
using SecP256R1Curve = Org.BouncyCastle.Math.EC.Custom.Sec.SecP256R1Curve;
using SecP384R1Curve = Org.BouncyCastle.Math.EC.Custom.Sec.SecP384R1Curve;
using SecP521R1Curve = Org.BouncyCastle.Math.EC.Custom.Sec.SecP521R1Curve;
using SecT113R1Curve = Org.BouncyCastle.Math.EC.Custom.Sec.SecT113R1Curve;
using SecT113R2Curve = Org.BouncyCastle.Math.EC.Custom.Sec.SecT113R2Curve;
using SecT131R1Curve = Org.BouncyCastle.Math.EC.Custom.Sec.SecT131R1Curve;
using SecT131R2Curve = Org.BouncyCastle.Math.EC.Custom.Sec.SecT131R2Curve;
using SecT163K1Curve = Org.BouncyCastle.Math.EC.Custom.Sec.SecT163K1Curve;
using SecT163R1Curve = Org.BouncyCastle.Math.EC.Custom.Sec.SecT163R1Curve;
using SecT163R2Curve = Org.BouncyCastle.Math.EC.Custom.Sec.SecT163R2Curve;
using SecT193R1Curve = Org.BouncyCastle.Math.EC.Custom.Sec.SecT193R1Curve;
using SecT193R2Curve = Org.BouncyCastle.Math.EC.Custom.Sec.SecT193R2Curve;
using SecT233K1Curve = Org.BouncyCastle.Math.EC.Custom.Sec.SecT233K1Curve;
using SecT233R1Curve = Org.BouncyCastle.Math.EC.Custom.Sec.SecT233R1Curve;
using SecT239K1Curve = Org.BouncyCastle.Math.EC.Custom.Sec.SecT239K1Curve;
using SecT283K1Curve = Org.BouncyCastle.Math.EC.Custom.Sec.SecT283K1Curve;
using SecT283R1Curve = Org.BouncyCastle.Math.EC.Custom.Sec.SecT283R1Curve;
using SecT409K1Curve = Org.BouncyCastle.Math.EC.Custom.Sec.SecT409K1Curve;
using SecT409R1Curve = Org.BouncyCastle.Math.EC.Custom.Sec.SecT409R1Curve;
using SecT571K1Curve = Org.BouncyCastle.Math.EC.Custom.Sec.SecT571K1Curve;
using SecT571R1Curve = Org.BouncyCastle.Math.EC.Custom.Sec.SecT571R1Curve;
using WNafUtilities = Org.BouncyCastle.Math.EC.Multiplier.WNafUtilities;
using X9ECParameters = Org.BouncyCastle.Asn1.X9.X9ECParameters;
using X9ECParametersHolder = Org.BouncyCastle.Asn1.X9.X9ECParametersHolder;
using X9ECPoint = Org.BouncyCastle.Asn1.X9.X9ECPoint;

public partial class CustomNamedCurves {
	private static X9ECPoint ConfigureBasepoint(ECCurve curve, string encoding) {
		X9ECPoint G = new X9ECPoint(curve, Hex.DecodeStrict(encoding));
		WNafUtilities.ConfigureBasepoint(G.Point);
		return G;
	}

	private static ECCurve ConfigureCurve(ECCurve curve) {
		return curve;
	}

	private static ECCurve ConfigureCurveGLV(ECCurve c, GlvTypeBParameters p) {
		return c.Configure().SetEndomorphism(new GlvTypeBEndomorphism(c, p)).Create();
	}

	internal sealed class X9ECParametersHolder_1 : X9ECParametersHolder {
		internal X9ECParametersHolder_1() {
		}

		protected override ECCurve CreateCurve() {
			return CustomNamedCurves.ConfigureCurve(new Curve25519());
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = null;
			ECCurve curve = Curve;
			/*
			 * NOTE: Curve25519 was specified in Montgomery form. Rewriting in Weierstrass form
			 * involves substitution of variables, so the base-point x coordinate is 9 + (486662 / 3).
			 *
			 * The Curve25519 paper doesn't say which of the two possible y values the base
			 * point has. The choice here is guided by language in the Ed25519 paper.
			 *
			 * (The other possible y value is 5F51E65E475F794B1FE122D388B72EB36DC2B28192839E4DD6163A5D81312C14)
			 */
			X9ECPoint G = CustomNamedCurves.ConfigureBasepoint(curve, "042AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD245A20AE19A1B8A086B4E01EDD2C7748D14C923D4D7E6D7C61B229E9C5A27ECED3D9");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * curve25519
	 */
	internal static X9ECParametersHolder curve25519;

	internal sealed class X9ECParametersHolder_2 : X9ECParametersHolder {
		internal X9ECParametersHolder_2() {
		}

		protected override ECCurve CreateCurve() {
			return CustomNamedCurves.ConfigureCurve(new SecP128R1Curve());
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = Hex.DecodeStrict("000E0D4D696E6768756151750CC03A4473D03679");
			ECCurve curve = Curve;
			X9ECPoint G = CustomNamedCurves.ConfigureBasepoint(curve, "04161FF7528B899B2D0C28607CA52C5B86CF5AC8395BAFEB13C02DA292DDED7A83");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * secp128r1
	 */
	internal static X9ECParametersHolder secp128r1;

	internal sealed class X9ECParametersHolder_3 : X9ECParametersHolder {
		internal X9ECParametersHolder_3() {
		}

		protected override ECCurve CreateCurve() {
			GlvTypeBParameters glv = new GlvTypeBParameters(new BigInteger("9ba48cba5ebcb9b6bd33b92830b2a2e0e192f10a", 16), new BigInteger("c39c6c3b3a36d7701b9c71a1f5804ae5d0003f4", 16), new ScalarSplitParameters(new BigInteger[] { new BigInteger("9162fbe73984472a0a9e", 16), new BigInteger("-96341f1138933bc2f505", 16) }, new BigInteger[] { new BigInteger("127971af8721782ecffa3", 16), new BigInteger("9162fbe73984472a0a9e", 16) }, new BigInteger("9162fbe73984472a0a9d0590", 16), new BigInteger("96341f1138933bc2f503fd44", 16), 176));
			return CustomNamedCurves.ConfigureCurveGLV(new SecP160K1Curve(), glv);
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = null;
			ECCurve curve = Curve;
			X9ECPoint G = CustomNamedCurves.ConfigureBasepoint(curve, "043B4C382CE37AA192A4019E763036F4F5DD4D7EBB938CF935318FDCED6BC28286531733C3F03C4FEE");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * secp160k1
	 */
	internal static X9ECParametersHolder secp160k1;

	internal sealed class X9ECParametersHolder_4 : X9ECParametersHolder {
		internal X9ECParametersHolder_4() {
		}

		protected override ECCurve CreateCurve() {
			return CustomNamedCurves.ConfigureCurve(new SecP160R1Curve());
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = Hex.DecodeStrict("1053CDE42C14D696E67687561517533BF3F83345");
			ECCurve curve = Curve;
			X9ECPoint G = CustomNamedCurves.ConfigureBasepoint(curve, "044A96B5688EF573284664698968C38BB913CBFC8223A628553168947D59DCC912042351377AC5FB32");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * secp160r1
	 */
	internal static X9ECParametersHolder secp160r1;

	internal sealed class X9ECParametersHolder_5 : X9ECParametersHolder {
		internal X9ECParametersHolder_5() {
		}

		protected override ECCurve CreateCurve() {
			return CustomNamedCurves.ConfigureCurve(new SecP160R2Curve());
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = Hex.DecodeStrict("B99B99B099B323E02709A4D696E6768756151751");
			ECCurve curve = Curve;
			X9ECPoint G = CustomNamedCurves.ConfigureBasepoint(curve, "0452DCB034293A117E1F4FF11B30F7199D3144CE6DFEAFFEF2E331F296E071FA0DF9982CFEA7D43F2E");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * secp160r2
	 */
	internal static X9ECParametersHolder secp160r2;

	internal sealed class X9ECParametersHolder_6 : X9ECParametersHolder {
		internal X9ECParametersHolder_6() {
		}

		protected override ECCurve CreateCurve() {
			GlvTypeBParameters glv = new GlvTypeBParameters(new BigInteger("bb85691939b869c1d087f601554b96b80cb4f55b35f433c2", 16), new BigInteger("3d84f26c12238d7b4f3d516613c1759033b1a5800175d0b1", 16), new ScalarSplitParameters(new BigInteger[] { new BigInteger("71169be7330b3038edb025f1", 16), new BigInteger("-b3fb3400dec5c4adceb8655c", 16) }, new BigInteger[] { new BigInteger("12511cfe811d0f4e6bc688b4d", 16), new BigInteger("71169be7330b3038edb025f1", 16) }, new BigInteger("71169be7330b3038edb025f1d0f9", 16), new BigInteger("b3fb3400dec5c4adceb8655d4c94", 16), 208));
			return CustomNamedCurves.ConfigureCurveGLV(new SecP192K1Curve(), glv);
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = null;
			ECCurve curve = Curve;
			X9ECPoint G = CustomNamedCurves.ConfigureBasepoint(curve, "04DB4FF10EC057E9AE26B07D0280B7F4341DA5D1B1EAE06C7D9B2F2F6D9C5628A7844163D015BE86344082AA88D95E2F9D");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * secp192k1
	 */
	internal static X9ECParametersHolder secp192k1;

	internal sealed class X9ECParametersHolder_7 : X9ECParametersHolder {
		internal X9ECParametersHolder_7() {
		}

		protected override ECCurve CreateCurve() {
			return CustomNamedCurves.ConfigureCurve(new SecP192R1Curve());
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = Hex.DecodeStrict("3045AE6FC8422F64ED579528D38120EAE12196D5");
			ECCurve curve = Curve;
			X9ECPoint G = CustomNamedCurves.ConfigureBasepoint(curve, "04188DA80EB03090F67CBF20EB43A18800F4FF0AFD82FF101207192B95FFC8DA78631011ED6B24CDD573F977A11E794811");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * secp192r1
	 */
	internal static X9ECParametersHolder secp192r1;

	internal sealed class X9ECParametersHolder_8 : X9ECParametersHolder {
		internal X9ECParametersHolder_8() {
		}

		protected override ECCurve CreateCurve() {
			GlvTypeBParameters glv = new GlvTypeBParameters(new BigInteger("fe0e87005b4e83761908c5131d552a850b3f58b749c37cf5b84d6768", 16), new BigInteger("60dcd2104c4cbc0be6eeefc2bdd610739ec34e317f9b33046c9e4788", 16), new ScalarSplitParameters(new BigInteger[] { new BigInteger("6b8cf07d4ca75c88957d9d670591", 16), new BigInteger("-b8adf1378a6eb73409fa6c9c637d", 16) }, new BigInteger[] { new BigInteger("1243ae1b4d71613bc9f780a03690e", 16), new BigInteger("6b8cf07d4ca75c88957d9d670591", 16) }, new BigInteger("6b8cf07d4ca75c88957d9d67059037a4", 16), new BigInteger("b8adf1378a6eb73409fa6c9c637ba7f5", 16), 240));
			return CustomNamedCurves.ConfigureCurveGLV(new SecP224K1Curve(), glv);
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = null;
			ECCurve curve = Curve;
			X9ECPoint G = CustomNamedCurves.ConfigureBasepoint(curve, "04A1455B334DF099DF30FC28A169A467E9E47075A90F7E650EB6B7A45C7E089FED7FBA344282CAFBD6F7E319F7C0B0BD59E2CA4BDB556D61A5");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * secp224k1
	 */
	internal static X9ECParametersHolder secp224k1;

	internal sealed class X9ECParametersHolder_9 : X9ECParametersHolder {
		internal X9ECParametersHolder_9() {
		}

		protected override ECCurve CreateCurve() {
			return CustomNamedCurves.ConfigureCurve(new SecP224R1Curve());
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = Hex.DecodeStrict("BD71344799D5C7FCDC45B59FA3B9AB8F6A948BC5");
			ECCurve curve = Curve;
			X9ECPoint G = CustomNamedCurves.ConfigureBasepoint(curve, "04B70E0CBD6BB4BF7F321390B94A03C1D356C21122343280D6115C1D21BD376388B5F723FB4C22DFE6CD4375A05A07476444D5819985007E34");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * secp224r1
	 */
	internal static X9ECParametersHolder secp224r1;

	internal sealed class X9ECParametersHolder_10 : X9ECParametersHolder {
		internal X9ECParametersHolder_10() {
		}

		protected override ECCurve CreateCurve() {
			GlvTypeBParameters glv = new GlvTypeBParameters(new BigInteger("7ae96a2b657c07106e64479eac3434e99cf0497512f58995c1396c28719501ee", 16), new BigInteger("5363ad4cc05c30e0a5261c028812645a122e22ea20816678df02967c1b23bd72", 16), new ScalarSplitParameters(new BigInteger[] { new BigInteger("3086d221a7d46bcde86c90e49284eb15", 16), new BigInteger("-e4437ed6010e88286f547fa90abfe4c3", 16) }, new BigInteger[] { new BigInteger("114ca50f7a8e2f3f657c1108d9d44cfd8", 16), new BigInteger("3086d221a7d46bcde86c90e49284eb15", 16) }, new BigInteger("3086d221a7d46bcde86c90e49284eb153dab", 16), new BigInteger("e4437ed6010e88286f547fa90abfe4c42212", 16), 272));
			return CustomNamedCurves.ConfigureCurveGLV(new SecP256K1Curve(), glv);
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = null;
			ECCurve curve = Curve;
			X9ECPoint G = CustomNamedCurves.ConfigureBasepoint(curve, "0479BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * secp256k1
	 */
	internal static X9ECParametersHolder secp256k1;

	internal sealed class X9ECParametersHolder_11 : X9ECParametersHolder {
		internal X9ECParametersHolder_11() {
		}

		protected override ECCurve CreateCurve() {
			return CustomNamedCurves.ConfigureCurve(new SecP256R1Curve());
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = Hex.DecodeStrict("C49D360886E704936A6678E1139D26B7819F7E90");
			ECCurve curve = Curve;
			X9ECPoint G = CustomNamedCurves.ConfigureBasepoint(curve, "046B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C2964FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * secp256r1
	 */
	internal static X9ECParametersHolder secp256r1;

	internal sealed class X9ECParametersHolder_12 : X9ECParametersHolder {
		internal X9ECParametersHolder_12() {
		}

		protected override ECCurve CreateCurve() {
			return CustomNamedCurves.ConfigureCurve(new SecP384R1Curve());
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = Hex.DecodeStrict("A335926AA319A27A1D00896A6773A4827ACDAC73");
			ECCurve curve = Curve;
			X9ECPoint G = CustomNamedCurves.ConfigureBasepoint(curve, "04" + "AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7" + "3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * secp384r1
	 */
	internal static X9ECParametersHolder secp384r1;

	internal sealed class X9ECParametersHolder_13 : X9ECParametersHolder {
		internal X9ECParametersHolder_13() {
		}

		protected override ECCurve CreateCurve() {
			return CustomNamedCurves.ConfigureCurve(new SecP521R1Curve());
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = Hex.DecodeStrict("D09E8800291CB85396CC6717393284AAA0DA64BA");
			ECCurve curve = Curve;
			X9ECPoint G = CustomNamedCurves.ConfigureBasepoint(curve, "04" + "00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66" + "011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * secp521r1
	 */
	internal static X9ECParametersHolder secp521r1;

	internal sealed class X9ECParametersHolder_14 : X9ECParametersHolder {
		internal X9ECParametersHolder_14() {
		}

		protected override ECCurve CreateCurve() {
			return CustomNamedCurves.ConfigureCurve(new SecT113R1Curve());
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = Hex.DecodeStrict("10E723AB14D696E6768756151756FEBF8FCB49A9");
			ECCurve curve = Curve;
			X9ECPoint G = CustomNamedCurves.ConfigureBasepoint(curve, "04009D73616F35F4AB1407D73562C10F00A52830277958EE84D1315ED31886");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * sect113r1
	 */
	internal static X9ECParametersHolder sect113r1;

	internal sealed class X9ECParametersHolder_15 : X9ECParametersHolder {
		internal X9ECParametersHolder_15() {
		}

		protected override ECCurve CreateCurve() {
			return CustomNamedCurves.ConfigureCurve(new SecT113R2Curve());
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = Hex.DecodeStrict("10C0FB15760860DEF1EEF4D696E676875615175D");
			ECCurve curve = Curve;
			X9ECPoint G = CustomNamedCurves.ConfigureBasepoint(curve, "0401A57A6A7B26CA5EF52FCDB816479700B3ADC94ED1FE674C06E695BABA1D");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * sect113r2
	 */
	internal static X9ECParametersHolder sect113r2;

	internal sealed class X9ECParametersHolder_16 : X9ECParametersHolder {
		internal X9ECParametersHolder_16() {
		}

		protected override ECCurve CreateCurve() {
			return CustomNamedCurves.ConfigureCurve(new SecT131R1Curve());
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = Hex.DecodeStrict("4D696E676875615175985BD3ADBADA21B43A97E2");
			ECCurve curve = Curve;
			X9ECPoint G = CustomNamedCurves.ConfigureBasepoint(curve, "040081BAF91FDF9833C40F9C181343638399078C6E7EA38C001F73C8134B1B4EF9E150");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * sect131r1
	 */
	internal static X9ECParametersHolder sect131r1;

	internal sealed class X9ECParametersHolder_17 : X9ECParametersHolder {
		internal X9ECParametersHolder_17() {
		}

		protected override ECCurve CreateCurve() {
			return CustomNamedCurves.ConfigureCurve(new SecT131R2Curve());
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = Hex.DecodeStrict("985BD3ADBAD4D696E676875615175A21B43A97E3");
			ECCurve curve = Curve;
			X9ECPoint G = CustomNamedCurves.ConfigureBasepoint(curve, "040356DCD8F2F95031AD652D23951BB366A80648F06D867940A5366D9E265DE9EB240F");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * sect131r2
	 */
	internal static X9ECParametersHolder sect131r2;

	internal sealed class X9ECParametersHolder_18 : X9ECParametersHolder {
		internal X9ECParametersHolder_18() {
		}

		protected override ECCurve CreateCurve() {
			return CustomNamedCurves.ConfigureCurve(new SecT163K1Curve());
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = null;
			ECCurve curve = Curve;
			X9ECPoint G = CustomNamedCurves.ConfigureBasepoint(curve, "0402FE13C0537BBC11ACAA07D793DE4E6D5E5C94EEE80289070FB05D38FF58321F2E800536D538CCDAA3D9");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * sect163k1
	 */
	internal static X9ECParametersHolder sect163k1;

	internal sealed class X9ECParametersHolder_19 : X9ECParametersHolder {
		internal X9ECParametersHolder_19() {
		}

		protected override ECCurve CreateCurve() {
			return CustomNamedCurves.ConfigureCurve(new SecT163R1Curve());
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = Hex.DecodeStrict("24B7B137C8A14D696E6768756151756FD0DA2E5C");
			ECCurve curve = Curve;
			X9ECPoint G = CustomNamedCurves.ConfigureBasepoint(curve, "040369979697AB43897789566789567F787A7876A65400435EDB42EFAFB2989D51FEFCE3C80988F41FF883");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * sect163r1
	 */
	internal static X9ECParametersHolder sect163r1;

	internal sealed class X9ECParametersHolder_20 : X9ECParametersHolder {
		internal X9ECParametersHolder_20() {
		}

		protected override ECCurve CreateCurve() {
			return CustomNamedCurves.ConfigureCurve(new SecT163R2Curve());
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = Hex.DecodeStrict("85E25BFE5C86226CDB12016F7553F9D0E693A268");
			ECCurve curve = Curve;
			X9ECPoint G = CustomNamedCurves.ConfigureBasepoint(curve, "0403F0EBA16286A2D57EA0991168D4994637E8343E3600D51FBC6C71A0094FA2CDD545B11C5C0C797324F1");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * sect163r2
	 */
	internal static X9ECParametersHolder sect163r2;

	internal sealed class X9ECParametersHolder_21 : X9ECParametersHolder {
		internal X9ECParametersHolder_21() {
		}

		protected override ECCurve CreateCurve() {
			return CustomNamedCurves.ConfigureCurve(new SecT193R1Curve());
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = Hex.DecodeStrict("103FAEC74D696E676875615175777FC5B191EF30");
			ECCurve curve = Curve;
			X9ECPoint G = CustomNamedCurves.ConfigureBasepoint(curve, "0401F481BC5F0FF84A74AD6CDF6FDEF4BF6179625372D8C0C5E10025E399F2903712CCF3EA9E3A1AD17FB0B3201B6AF7CE1B05");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * sect193r1
	 */
	internal static X9ECParametersHolder sect193r1;

	internal sealed class X9ECParametersHolder_22 : X9ECParametersHolder {
		internal X9ECParametersHolder_22() {
		}

		protected override ECCurve CreateCurve() {
			return CustomNamedCurves.ConfigureCurve(new SecT193R2Curve());
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = Hex.DecodeStrict("10B7B4D696E676875615175137C8A16FD0DA2211");
			ECCurve curve = Curve;
			X9ECPoint G = CustomNamedCurves.ConfigureBasepoint(curve, "0400D9B67D192E0367C803F39E1A7E82CA14A651350AAE617E8F01CE94335607C304AC29E7DEFBD9CA01F596F927224CDECF6C");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * sect193r2
	 */
	internal static X9ECParametersHolder sect193r2;

	internal sealed class X9ECParametersHolder_23 : X9ECParametersHolder {
		internal X9ECParametersHolder_23() {
		}

		protected override ECCurve CreateCurve() {
			return CustomNamedCurves.ConfigureCurve(new SecT233K1Curve());
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = null;
			ECCurve curve = Curve;
			X9ECPoint G = CustomNamedCurves.ConfigureBasepoint(curve, "04017232BA853A7E731AF129F22FF4149563A419C26BF50A4C9D6EEFAD612601DB537DECE819B7F70F555A67C427A8CD9BF18AEB9B56E0C11056FAE6A3");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * sect233k1
	 */
	internal static X9ECParametersHolder sect233k1;

	internal sealed class X9ECParametersHolder_24 : X9ECParametersHolder {
		internal X9ECParametersHolder_24() {
		}

		protected override ECCurve CreateCurve() {
			return CustomNamedCurves.ConfigureCurve(new SecT233R1Curve());
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = Hex.DecodeStrict("74D59FF07F6B413D0EA14B344B20A2DB049B50C3");
			ECCurve curve = Curve;
			X9ECPoint G = CustomNamedCurves.ConfigureBasepoint(curve, "0400FAC9DFCBAC8313BB2139F1BB755FEF65BC391F8B36F8F8EB7371FD558B01006A08A41903350678E58528BEBF8A0BEFF867A7CA36716F7E01F81052");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * sect233r1
	 */
	internal static X9ECParametersHolder sect233r1;

	internal sealed class X9ECParametersHolder_25 : X9ECParametersHolder {
		internal X9ECParametersHolder_25() {
		}

		protected override ECCurve CreateCurve() {
			return CustomNamedCurves.ConfigureCurve(new SecT239K1Curve());
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = null;
			ECCurve curve = Curve;
			X9ECPoint G = CustomNamedCurves.ConfigureBasepoint(curve, "0429A0B6A887A983E9730988A68727A8B2D126C44CC2CC7B2A6555193035DC76310804F12E549BDB011C103089E73510ACB275FC312A5DC6B76553F0CA");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * sect239k1
	 */
	internal static X9ECParametersHolder sect239k1;

	internal sealed class X9ECParametersHolder_26 : X9ECParametersHolder {
		internal X9ECParametersHolder_26() {
		}

		protected override ECCurve CreateCurve() {
			return CustomNamedCurves.ConfigureCurve(new SecT283K1Curve());
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = null;
			ECCurve curve = Curve;
			X9ECPoint G = CustomNamedCurves.ConfigureBasepoint(curve, "04" + "0503213F78CA44883F1A3B8162F188E553CD265F23C1567A16876913B0C2AC2458492836" + "01CCDA380F1C9E318D90F95D07E5426FE87E45C0E8184698E45962364E34116177DD2259");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * sect283k1
	 */
	internal static X9ECParametersHolder sect283k1;

	internal sealed class X9ECParametersHolder_27 : X9ECParametersHolder {
		internal X9ECParametersHolder_27() {
		}

		protected override ECCurve CreateCurve() {
			return CustomNamedCurves.ConfigureCurve(new SecT283R1Curve());
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = Hex.DecodeStrict("77E2B07370EB0F832A6DD5B62DFC88CD06BB84BE");
			ECCurve curve = Curve;
			X9ECPoint G = CustomNamedCurves.ConfigureBasepoint(curve, "04" + "05F939258DB7DD90E1934F8C70B0DFEC2EED25B8557EAC9C80E2E198F8CDBECD86B12053" + "03676854FE24141CB98FE6D4B20D02B4516FF702350EDDB0826779C813F0DF45BE8112F4");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * sect283r1
	 */
	internal static X9ECParametersHolder sect283r1;

	internal sealed class X9ECParametersHolder_28 : X9ECParametersHolder {
		internal X9ECParametersHolder_28() {
		}

		protected override ECCurve CreateCurve() {
			return CustomNamedCurves.ConfigureCurve(new SecT409K1Curve());
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = null;
			ECCurve curve = Curve;
			X9ECPoint G = CustomNamedCurves.ConfigureBasepoint(curve, "04" + "0060F05F658F49C1AD3AB1890F7184210EFD0987E307C84C27ACCFB8F9F67CC2C460189EB5AAAA62EE222EB1B35540CFE9023746" + "01E369050B7C4E42ACBA1DACBF04299C3460782F918EA427E6325165E9EA10E3DA5F6C42E9C55215AA9CA27A5863EC48D8E0286B");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * sect409k1
	 */
	internal static X9ECParametersHolder sect409k1;

	internal sealed class X9ECParametersHolder_29 : X9ECParametersHolder {
		internal X9ECParametersHolder_29() {
		}

		protected override ECCurve CreateCurve() {
			return CustomNamedCurves.ConfigureCurve(new SecT409R1Curve());
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = Hex.DecodeStrict("4099B5A457F9D69F79213D094C4BCD4D4262210B");
			ECCurve curve = Curve;
			X9ECPoint G = CustomNamedCurves.ConfigureBasepoint(curve, "04" + "015D4860D088DDB3496B0C6064756260441CDE4AF1771D4DB01FFE5B34E59703DC255A868A1180515603AEAB60794E54BB7996A7" + "0061B1CFAB6BE5F32BBFA78324ED106A7636B9C5A7BD198D0158AA4F5488D08F38514F1FDF4B4F40D2181B3681C364BA0273C706");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * sect409r1
	 */
	internal static X9ECParametersHolder sect409r1;

	internal sealed class X9ECParametersHolder_30 : X9ECParametersHolder {
		internal X9ECParametersHolder_30() {
		}

		protected override ECCurve CreateCurve() {
			return CustomNamedCurves.ConfigureCurve(new SecT571K1Curve());
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = null;
			ECCurve curve = Curve;
			X9ECPoint G = CustomNamedCurves.ConfigureBasepoint(curve, "04" + "026EB7A859923FBC82189631F8103FE4AC9CA2970012D5D46024804801841CA44370958493B205E647DA304DB4CEB08CBBD1BA39494776FB988B47174DCA88C7E2945283A01C8972" + "0349DC807F4FBF374F4AEADE3BCA95314DD58CEC9F307A54FFC61EFC006D8A2C9D4979C0AC44AEA74FBEBBB9F772AEDCB620B01A7BA7AF1B320430C8591984F601CD4C143EF1C7A3");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * sect571k1
	 */
	internal static X9ECParametersHolder sect571k1;

	internal sealed class X9ECParametersHolder_31 : X9ECParametersHolder {
		internal X9ECParametersHolder_31() {
		}

		protected override ECCurve CreateCurve() {
			return CustomNamedCurves.ConfigureCurve(new SecT571R1Curve());
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = Hex.DecodeStrict("2AA058F73A0E33AB486B0F610410C53A7F132310");
			ECCurve curve = Curve;
			X9ECPoint G = CustomNamedCurves.ConfigureBasepoint(curve, "04" + "0303001D34B856296C16C0D40D3CD7750A93D1D2955FA80AA5F40FC8DB7B2ABDBDE53950F4C0D293CDD711A35B67FB1499AE60038614F1394ABFA3B4C850D927E1E7769C8EEC2D19" + "037BF27342DA639B6DCCFFFEB73D69D78C6C27A6009CBBCA1980F8533921E8A684423E43BAB08A576291AF8F461BB2A8B3531D2F0485C19B16E2F1516E23DD3C1A4827AF1B8AC15B");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * sect571r1
	 */
	internal static X9ECParametersHolder sect571r1;

	internal sealed class X9ECParametersHolder_32 : X9ECParametersHolder {
		internal X9ECParametersHolder_32() {
		}

		protected override ECCurve CreateCurve() {
			return CustomNamedCurves.ConfigureCurve(new SM2P256V1Curve());
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = null;
			ECCurve curve = Curve;
			X9ECPoint G = CustomNamedCurves.ConfigureBasepoint(curve, "0432C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7BC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * sm2p256v1
	 */
	internal static X9ECParametersHolder sm2p256v1;

	internal static readonly Hashtable<object, object> nameToCurve;

	internal static readonly Hashtable<object, object> nameToOID;

	internal static readonly Hashtable<object, object> oidToCurve;

	internal static readonly Hashtable<object, object> oidToName;

	internal static readonly Vector<object> names;

	internal static void DefineCurve(string name, X9ECParametersHolder holder) {
		names.AddElement(name);
		name = global::Org.BouncyCastle.Utilities.Strings.ToLowerCase(name);
		nameToCurve.Put(name, holder);
	}

	internal static void DefineCurveWithOID(string name, DerObjectIdentifier oid, X9ECParametersHolder holder) {
		names.AddElement(name);
		oidToName.Put(oid, name);
		oidToCurve.Put(oid, holder);
		name = global::Org.BouncyCastle.Utilities.Strings.ToLowerCase(name);
		nameToOID.Put(name, oid);
		nameToCurve.Put(name, holder);
	}

	internal static void DefineCurveAlias(string name, DerObjectIdentifier oid) {
		object curve = oidToCurve.Get(oid);
		if (curve == null) {
			throw new System.InvalidOperationException();
		}
		name = global::Org.BouncyCastle.Utilities.Strings.ToLowerCase(name);
		nameToOID.Put(name, oid);
		nameToCurve.Put(name, curve);
	}

	public static X9ECParameters GetByName(string name) {
		X9ECParametersHolder holder = GetByNameLazy(name);
		return holder == null ? null : holder.Parameters;
	}

	public static X9ECParametersHolder GetByNameLazy(string name) {
		return (X9ECParametersHolder)nameToCurve.Get(global::Org.BouncyCastle.Utilities.Strings.ToLowerCase(name));
	}

	/// <summary>
	/// return the X9ECParameters object for the named curve represented by the passed in object
	/// identifier. Null if the curve isn't present.
	/// </summary>
	/// <param name="oid">an object identifier representing a named curve, if present.</param>
	public static X9ECParameters GetByOid(DerObjectIdentifier oid) {
		X9ECParametersHolder holder = GetByOidLazy(oid);
		return holder == null ? null : holder.Parameters;
	}

	public static X9ECParametersHolder GetByOidLazy(DerObjectIdentifier oid) {
		return (X9ECParametersHolder)oidToCurve.Get(oid);
	}

	/// <summary>
	/// return the object identifier signified by the passed in name. Null if there is no object
	/// identifier associated with name.
	/// </summary>
	/// <returns>the object identifier associated with name, if present.</returns>
	public static DerObjectIdentifier GetOid(string name) {
		return (DerObjectIdentifier)nameToOID.Get(global::Org.BouncyCastle.Utilities.Strings.ToLowerCase(name));
	}

	/// <summary>return the named curve name represented by the given object identifier.</summary>
	public static string GetName(DerObjectIdentifier oid) {
		return (string)oidToName.Get(oid);
	}

	/// <summary>returns an enumeration containing the name strings for curves contained in this structure.</summary>
	public static System.Collections.Generic.IEnumerable<System.String> Names {
		get {
			return Org.BouncyCastle.Sharpen.NetCollections.ToList<System.String>(names.Elements());
		}
	}

	static CustomNamedCurves() {
		curve25519 = new X9ECParametersHolder_1();
		secp128r1 = new X9ECParametersHolder_2();
		secp160k1 = new X9ECParametersHolder_3();
		secp160r1 = new X9ECParametersHolder_4();
		secp160r2 = new X9ECParametersHolder_5();
		secp192k1 = new X9ECParametersHolder_6();
		secp192r1 = new X9ECParametersHolder_7();
		secp224k1 = new X9ECParametersHolder_8();
		secp224r1 = new X9ECParametersHolder_9();
		secp256k1 = new X9ECParametersHolder_10();
		secp256r1 = new X9ECParametersHolder_11();
		secp384r1 = new X9ECParametersHolder_12();
		secp521r1 = new X9ECParametersHolder_13();
		sect113r1 = new X9ECParametersHolder_14();
		sect113r2 = new X9ECParametersHolder_15();
		sect131r1 = new X9ECParametersHolder_16();
		sect131r2 = new X9ECParametersHolder_17();
		sect163k1 = new X9ECParametersHolder_18();
		sect163r1 = new X9ECParametersHolder_19();
		sect163r2 = new X9ECParametersHolder_20();
		sect193r1 = new X9ECParametersHolder_21();
		sect193r2 = new X9ECParametersHolder_22();
		sect233k1 = new X9ECParametersHolder_23();
		sect233r1 = new X9ECParametersHolder_24();
		sect239k1 = new X9ECParametersHolder_25();
		sect283k1 = new X9ECParametersHolder_26();
		sect283r1 = new X9ECParametersHolder_27();
		sect409k1 = new X9ECParametersHolder_28();
		sect409r1 = new X9ECParametersHolder_29();
		sect571k1 = new X9ECParametersHolder_30();
		sect571r1 = new X9ECParametersHolder_31();
		sm2p256v1 = new X9ECParametersHolder_32();
		nameToCurve = new Hashtable<object, object>();
		nameToOID = new Hashtable<object, object>();
		oidToCurve = new Hashtable<object, object>();
		oidToName = new Hashtable<object, object>();
		names = new Vector<object>();
		{
			DefineCurveWithOID("curve25519", CryptlibObjectIdentifiers.curvey25519, curve25519);
			//        defineCurveWithOID("secp112r1", SECObjectIdentifiers.secp112r1, secp112r1);
			//        defineCurveWithOID("secp112r2", SECObjectIdentifiers.secp112r2, secp112r2);
			DefineCurveWithOID("secp128r1", ISecObjectIdentifiers.SecP128r1, secp128r1);
			//        defineCurveWithOID("secp128r2", SECObjectIdentifiers.secp128r2, secp128r2);
			DefineCurveWithOID("secp160k1", ISecObjectIdentifiers.SecP160k1, secp160k1);
			DefineCurveWithOID("secp160r1", ISecObjectIdentifiers.SecP160r1, secp160r1);
			DefineCurveWithOID("secp160r2", ISecObjectIdentifiers.SecP160r2, secp160r2);
			DefineCurveWithOID("secp192k1", ISecObjectIdentifiers.SecP192k1, secp192k1);
			DefineCurveWithOID("secp192r1", ISecObjectIdentifiers.SecP192r1, secp192r1);
			DefineCurveWithOID("secp224k1", ISecObjectIdentifiers.SecP224k1, secp224k1);
			DefineCurveWithOID("secp224r1", ISecObjectIdentifiers.SecP224r1, secp224r1);
			DefineCurveWithOID("secp256k1", ISecObjectIdentifiers.SecP256k1, secp256k1);
			DefineCurveWithOID("secp256r1", ISecObjectIdentifiers.SecP256r1, secp256r1);
			DefineCurveWithOID("secp384r1", ISecObjectIdentifiers.SecP384r1, secp384r1);
			DefineCurveWithOID("secp521r1", ISecObjectIdentifiers.SecP521r1, secp521r1);
			DefineCurveWithOID("sect113r1", ISecObjectIdentifiers.SecT113r1, sect113r1);
			DefineCurveWithOID("sect113r2", ISecObjectIdentifiers.SecT113r2, sect113r2);
			DefineCurveWithOID("sect131r1", ISecObjectIdentifiers.SecT131r1, sect131r1);
			DefineCurveWithOID("sect131r2", ISecObjectIdentifiers.SecT131r2, sect131r2);
			DefineCurveWithOID("sect163k1", ISecObjectIdentifiers.SecT163k1, sect163k1);
			DefineCurveWithOID("sect163r1", ISecObjectIdentifiers.SecT163r1, sect163r1);
			DefineCurveWithOID("sect163r2", ISecObjectIdentifiers.SecT163r2, sect163r2);
			DefineCurveWithOID("sect193r1", ISecObjectIdentifiers.SecT193r1, sect193r1);
			DefineCurveWithOID("sect193r2", ISecObjectIdentifiers.SecT193r2, sect193r2);
			DefineCurveWithOID("sect233k1", ISecObjectIdentifiers.SecT233k1, sect233k1);
			DefineCurveWithOID("sect233r1", ISecObjectIdentifiers.SecT233r1, sect233r1);
			DefineCurveWithOID("sect239k1", ISecObjectIdentifiers.SecT239k1, sect239k1);
			DefineCurveWithOID("sect283k1", ISecObjectIdentifiers.SecT283k1, sect283k1);
			DefineCurveWithOID("sect283r1", ISecObjectIdentifiers.SecT283r1, sect283r1);
			DefineCurveWithOID("sect409k1", ISecObjectIdentifiers.SecT409k1, sect409k1);
			DefineCurveWithOID("sect409r1", ISecObjectIdentifiers.SecT409r1, sect409r1);
			DefineCurveWithOID("sect571k1", ISecObjectIdentifiers.SecT571k1, sect571k1);
			DefineCurveWithOID("sect571r1", ISecObjectIdentifiers.SecT571r1, sect571r1);
			DefineCurveWithOID("sm2p256v1", IGMObjectIdentifiers.sm2p256v1, sm2p256v1);
			DefineCurveAlias("B-163", ISecObjectIdentifiers.SecT163r2);
			DefineCurveAlias("B-233", ISecObjectIdentifiers.SecT233r1);
			DefineCurveAlias("B-283", ISecObjectIdentifiers.SecT283r1);
			DefineCurveAlias("B-409", ISecObjectIdentifiers.SecT409r1);
			DefineCurveAlias("B-571", ISecObjectIdentifiers.SecT571r1);
			DefineCurveAlias("K-163", ISecObjectIdentifiers.SecT163k1);
			DefineCurveAlias("K-233", ISecObjectIdentifiers.SecT233k1);
			DefineCurveAlias("K-283", ISecObjectIdentifiers.SecT283k1);
			DefineCurveAlias("K-409", ISecObjectIdentifiers.SecT409k1);
			DefineCurveAlias("K-571", ISecObjectIdentifiers.SecT571k1);
			DefineCurveAlias("P-192", ISecObjectIdentifiers.SecP192r1);
			DefineCurveAlias("P-224", ISecObjectIdentifiers.SecP224r1);
			DefineCurveAlias("P-256", ISecObjectIdentifiers.SecP256r1);
			DefineCurveAlias("P-384", ISecObjectIdentifiers.SecP384r1);
			DefineCurveAlias("P-521", ISecObjectIdentifiers.SecP521r1);
		}
	}
}
