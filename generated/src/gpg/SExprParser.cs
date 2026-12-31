namespace Org.BouncyCastle.Gpg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CustomNamedCurves = Org.BouncyCastle.Crypto.EC.CustomNamedCurves;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DsaPublicBcpgKey = Org.BouncyCastle.Bcpg.DsaPublicBcpgKey;
using DsaSecretBcpgKey = Org.BouncyCastle.Bcpg.DsaSecretBcpgKey;
using ECDsaPublicBcpgKey = Org.BouncyCastle.Bcpg.ECDsaPublicBcpgKey;
using ECNamedCurveTable = Org.BouncyCastle.Asn1.X9.ECNamedCurveTable;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ECPublicBcpgKey = Org.BouncyCastle.Bcpg.ECPublicBcpgKey;
using ECSecretBcpgKey = Org.BouncyCastle.Bcpg.ECSecretBcpgKey;
using EdDsaPublicBcpgKey = Org.BouncyCastle.Bcpg.EdDsaPublicBcpgKey;
using IEdECObjectIdentifiers = Org.BouncyCastle.Asn1.EdEC.IEdECObjectIdentifiers;
using EdSecretBcpgKey = Org.BouncyCastle.Bcpg.EdSecretBcpgKey;
using ElGamalPublicBcpgKey = Org.BouncyCastle.Bcpg.ElGamalPublicBcpgKey;
using ElGamalSecretBcpgKey = Org.BouncyCastle.Bcpg.ElGamalSecretBcpgKey;
using IGnuObjectIdentifiers = Org.BouncyCastle.Asn1.Gnu.IGnuObjectIdentifiers;
using IBcpgKey = Org.BouncyCastle.Bcpg.IBcpgKey;
using IHashAlgorithmTags = Org.BouncyCastle.Bcpg.IHashAlgorithmTags;
using IKeyFingerPrintCalculator = Org.BouncyCastle.Bcpg.OpenPgp.IKeyFingerPrintCalculator;
using IPbeProtectionRemoverFactory = Org.BouncyCastle.Bcpg.OpenPgp.IPbeProtectionRemoverFactory;
using IPgpDigestCalculator = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDigestCalculator;
using IPgpDigestCalculatorProvider = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDigestCalculatorProvider;
using IPublicKeyAlgorithmTags = Org.BouncyCastle.Bcpg.IPublicKeyAlgorithmTags;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using Integers = Org.BouncyCastle.Utilities.Integers;
using PbeSecretKeyDecryptor = Org.BouncyCastle.Bcpg.OpenPgp.PbeSecretKeyDecryptor;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using PgpPublicKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKey;
using PgpSecretKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpSecretKey;
using PgpSecretKeyDecryptorWithAad = Org.BouncyCastle.Bcpg.OpenPgp.PgpSecretKeyDecryptorWithAad;
using PgpUtil = Org.BouncyCastle.Bcpg.OpenPgp.PgpUtil;
using PublicKeyPacket = Org.BouncyCastle.Bcpg.PublicKeyPacket;
using RsaPublicBcpgKey = Org.BouncyCastle.Bcpg.RsaPublicBcpgKey;
using RsaSecretBcpgKey = Org.BouncyCastle.Bcpg.RsaSecretBcpgKey;
using S2k = Org.BouncyCastle.Bcpg.S2k;
using SecretKeyPacket = Org.BouncyCastle.Bcpg.SecretKeyPacket;
using TeleTrusTNamedCurves = Org.BouncyCastle.Asn1.TeleTrust.TeleTrusTNamedCurves;
using X9ECParametersHolder = Org.BouncyCastle.Asn1.X9.X9ECParametersHolder;

/// <summary>A parser for secret keys stored in SExpr</summary>
public partial class SExprParser {
	private readonly IPgpDigestCalculatorProvider digestProvider;

	/// <summary>Base constructor.</summary>
	/// <param name="digestProvider">a provider for digest calculations. Used to confirm key protection hashes.</param>
	public SExprParser(IPgpDigestCalculatorProvider digestProvider) {
		this.digestProvider = digestProvider;
	}

	internal sealed class HashMap_1 : HashMap<int?, string[]> {
		internal HashMap_1() {
			Init_();
		}

		private void Init_() {
			{
				Put(Integers.ValueOf(SExprParser.IProtectionModeTags.OPENPGP_S2K3_OCB_AES), new string[] { "rsa", "n", "e", "protected-at" });
				Put(Integers.ValueOf(SExprParser.IProtectionModeTags.OPENPGP_S2K3_SHA1_AES_CBC), new string[] { "rsa", "n", "e", "d", "p", "q", "u", "protected-at" });
			}
		}
	}

	private static readonly Map<int?, string[]> rsaLabels = new HashMap_1();

	internal sealed class HashMap_2 : HashMap<int?, string[]> {
		internal HashMap_2() {
			Init_();
		}

		private void Init_() {
			{
				Put(Integers.ValueOf(SExprParser.IProtectionModeTags.OPENPGP_S2K3_OCB_AES), new string[] { "ecc", "curve", "flags", "q", "protected-at" });
				Put(Integers.ValueOf(SExprParser.IProtectionModeTags.OPENPGP_S2K3_SHA1_AES_CBC), new string[] { "ecc", "curve", "q", "d", "protected-at" });
			}
		}
	}

	private static readonly Map<int?, string[]> eccLabels = new HashMap_2();

	internal sealed class HashMap_3 : HashMap<int?, string[]> {
		internal HashMap_3() {
			Init_();
		}

		private void Init_() {
			{
				Put(Integers.ValueOf(SExprParser.IProtectionModeTags.OPENPGP_S2K3_OCB_AES), new string[] { "dsa", "p", "q", "g", "y", "protected-at" });
				Put(Integers.ValueOf(SExprParser.IProtectionModeTags.OPENPGP_S2K3_SHA1_AES_CBC), new string[] { "dsa", "p", "q", "g", "y", "x", "protected-at" });
			}
		}
	}

	private static readonly Map<int?, string[]> dsaLabels = new HashMap_3();

	internal sealed class HashMap_4 : HashMap<int?, string[]> {
		internal HashMap_4() {
			Init_();
		}

		private void Init_() {
			{
				//https://github.com/gpg/gnupg/blob/40227e42ea0f2f1cf9c9f506375446648df17e8d/agent/cvt-openpgp.c#L217
				Put(Integers.ValueOf(SExprParser.IProtectionModeTags.OPENPGP_S2K3_OCB_AES), new string[] { "elg", "p", "q", "g", "y", "protected-at" });
				Put(Integers.ValueOf(SExprParser.IProtectionModeTags.OPENPGP_S2K3_SHA1_AES_CBC), new string[] { "elg", "p", "q", "g", "y", "x", "protected-at" });
			}
		}
	}

	private static readonly Map<int?, string[]> elgLabels = new HashMap_4();

	private static readonly string[] rsaBigIntegers = new string[] { "n", "e" };

	private static readonly string[] dsaBigIntegers = new string[] { "p", "q", "g", "y" };

	private static readonly string[] elgBigIntegers = new string[] { "p", "g", "y" };

	public partial interface IProtectionFormatTypeTags {
		public const int PrivateKey = 1;

		public const int ProtectedPrivateKey = 2;

		public const int ShadowedPrivateKey = 3;

		public const int OpenpgpPrivateKey = 4;

		public const int ProtectedSharedSecret = 5;
	}

	internal partial interface IProtectionModeTags {
		public const int OPENPGP_S2K3_SHA1_AES_CBC = 1;

		public const int OPENPGP_S2K3_OCB_AES = 2;

		public const int OPENPGP_NATIVE = 3;
	}

	/// <summary>
	/// Parse a secret key from one of the GPG S expression keys associating it with the passed in public key.
	/// </summary>
	/// <returns>a secret key object.</returns>
	public virtual PgpSecretKey ParseSecretKey(InputStream inputStream, IPbeProtectionRemoverFactory keyProtectionRemoverFactory, PgpPublicKey pubKey) {
		if (pubKey == null) {
			throw new System.ArgumentNullException(null, "Public key cannot be null");
		}
		return Parse(inputStream, keyProtectionRemoverFactory, null, pubKey);
	}

	/// <summary>Parse a secret key from one of the GPG S expression keys.</summary>
	/// <returns>a secret key object.</returns>
	public virtual PgpSecretKey ParseSecretKey(InputStream inputStream, IPbeProtectionRemoverFactory keyProtectionRemoverFactory, IKeyFingerPrintCalculator fingerPrintCalculator) {
		return Parse(inputStream, keyProtectionRemoverFactory, fingerPrintCalculator, null);
	}

	private PgpSecretKey Parse(InputStream inputStream, IPbeProtectionRemoverFactory keyProtectionRemoverFactory, IKeyFingerPrintCalculator fingerPrintCalculator, PgpPublicKey pubKey) {
		int maxDepth = 10;
		// GnuPG 2.2.20+ defaults to the "Extended Private Key Format": a set of "Name: value"
		// header lines followed by the key S-expression under a "Key:" field, rather than a bare
		// canonical S-expression. Detect it here so this long-standing entry point handles both
		// layouts - the extended form otherwise fails in parseCanonical on the leading header
		// character (github #794).
		InputStream @in = inputStream.MarkSupported() ? inputStream : new BufferedInputStream(inputStream);
		if (PgpSecretKeyParser.IsExtendedSExpression(@in)) {
			PgpSecretKey key = PgpSecretKeyParser.Parse(@in, maxDepth).GetKeyData(pubKey, digestProvider, keyProtectionRemoverFactory, fingerPrintCalculator, maxDepth);
			if (key == null) {
				throw new PgpException("unknown key type found");
			}
			return key;
		}
		SExpression keyExpression = SExpression.ParseCanonical(@in, maxDepth);
		int type = GetProtectionType(keyExpression.GetString(0));
		if (type == SExprParser.IProtectionFormatTypeTags.PrivateKey || type == SExprParser.IProtectionFormatTypeTags.ProtectedPrivateKey || type == SExprParser.IProtectionFormatTypeTags.ShadowedPrivateKey) {
			SExpression expression = keyExpression.GetExpression(1);
			string keyType = expression.GetString(0);
			IPublicKeyAlgorithmTags[] secretKey = GetPGPSecretKey(keyProtectionRemoverFactory, fingerPrintCalculator, pubKey, maxDepth, type, expression, keyType, digestProvider);
			return new PgpSecretKey((SecretKeyPacket)secretKey[0], (PgpPublicKey)secretKey[1]);
		}
		throw new PgpException("unknown key type found");
	}

	internal sealed class IGetSecKeyDataOperation_5 : SExprParser.IGetSecKeyDataOperation {
		internal IGetSecKeyDataOperation_5(SExpression val_expression) {
			this.val_expression = val_expression;
		}

		public byte[] GetSecKeyData(SExpression keyIn) {
			BigInteger d = BigIntegers.FromUnsignedByteArray(keyIn.GetExpressionWithLabelOrFail("d").GetBytes(1));
			string curve = val_expression.GetExpressionWithLabel("curve").GetString(1);
			if (curve.StartsWithOrdinal("NIST") || curve.StartsWithOrdinal("brain")) {
				return (new ECSecretBcpgKey(d)).GetEncoded();
			}
			else {
				return (new EdSecretBcpgKey(d)).GetEncoded();
			}
		}

		internal readonly SExpression val_expression;
	}

	internal sealed class IgetPublicKeyOperation_6 : SExprParser.IgetPublicKeyOperation {
		internal IgetPublicKeyOperation_6() {
		}

		public IBcpgKey GetBasePublicKey(BigInteger[] bigIntegers) {
			return new DsaPublicBcpgKey(bigIntegers[0], bigIntegers[1], bigIntegers[2], bigIntegers[3]);
		}

		public void AssertPublicKeyMatch(IBcpgKey k1, IBcpgKey k2) {
			DsaPublicBcpgKey key1 = (DsaPublicBcpgKey)k1;
			DsaPublicBcpgKey key2 = (DsaPublicBcpgKey)k2;
			if (!key1.P.Equals(key2.P) || !key1.Q.Equals(key2.Q) || !key1.G.Equals(key2.G) || !key1.Y.Equals(key2.Y)) {
				throw new PgpException("passed in public key does not match secret key");
			}
		}
	}

	internal sealed class IGetSecKeyDataOperation_7 : SExprParser.IGetSecKeyDataOperation {
		internal IGetSecKeyDataOperation_7() {
		}

		public byte[] GetSecKeyData(SExpression keyIn) {
			BigInteger x = BigIntegers.FromUnsignedByteArray(keyIn.GetExpressionWithLabelOrFail("x").GetBytes(1));
			return (new DsaSecretBcpgKey(x)).GetEncoded();
		}
	}

	internal sealed class IgetPublicKeyOperation_8 : SExprParser.IgetPublicKeyOperation {
		internal IgetPublicKeyOperation_8() {
		}

		public IBcpgKey GetBasePublicKey(BigInteger[] bigIntegers) {
			return new ElGamalPublicBcpgKey(bigIntegers[0], bigIntegers[1], bigIntegers[2]);
		}

		public void AssertPublicKeyMatch(IBcpgKey k1, IBcpgKey k2) {
			ElGamalPublicBcpgKey key1 = (ElGamalPublicBcpgKey)k1;
			ElGamalPublicBcpgKey key2 = (ElGamalPublicBcpgKey)k2;
			if (!key1.P.Equals(key2.P) || !key1.G.Equals(key2.G) || !key1.Y.Equals(key2.Y)) {
				throw new PgpException("passed in public key does not match secret key");
			}
		}
	}

	internal sealed class IGetSecKeyDataOperation_9 : SExprParser.IGetSecKeyDataOperation {
		internal IGetSecKeyDataOperation_9() {
		}

		public byte[] GetSecKeyData(SExpression keyIn) {
			BigInteger x = BigIntegers.FromUnsignedByteArray(keyIn.GetExpressionWithLabelOrFail("x").GetBytes(1));
			return (new ElGamalSecretBcpgKey(x)).GetEncoded();
		}
	}

	internal sealed class IgetPublicKeyOperation_10 : SExprParser.IgetPublicKeyOperation {
		internal IgetPublicKeyOperation_10() {
		}

		public IBcpgKey GetBasePublicKey(BigInteger[] bigIntegers) {
			return new RsaPublicBcpgKey(bigIntegers[0], bigIntegers[1]);
		}

		public void AssertPublicKeyMatch(IBcpgKey k1, IBcpgKey k2) {
			RsaPublicBcpgKey key1 = (RsaPublicBcpgKey)k1;
			RsaPublicBcpgKey key2 = (RsaPublicBcpgKey)k2;
			if (!key1.Modulus.Equals(key2.Modulus) || !key1.PublicExponent.Equals(key2.PublicExponent)) {
				throw new PgpException("passed in public key does not match secret key");
			}
		}
	}

	internal sealed class IGetSecKeyDataOperation_11 : SExprParser.IGetSecKeyDataOperation {
		internal IGetSecKeyDataOperation_11() {
		}

		public byte[] GetSecKeyData(SExpression keyIn) {
			BigInteger d = BigIntegers.FromUnsignedByteArray(keyIn.GetExpressionWithLabelOrFail("d").GetBytes(1));
			BigInteger p = BigIntegers.FromUnsignedByteArray(keyIn.GetExpressionWithLabelOrFail("p").GetBytes(1));
			BigInteger q = BigIntegers.FromUnsignedByteArray(keyIn.GetExpressionWithLabelOrFail("q").GetBytes(1));
			return (new RsaSecretBcpgKey(d, p, q)).GetEncoded();
		}
	}

	public static IPublicKeyAlgorithmTags[] GetPGPSecretKey(IPbeProtectionRemoverFactory keyProtectionRemoverFactory, IKeyFingerPrintCalculator fingerPrintCalculator, PgpPublicKey pubKey, int maxDepth, int type, SExpression expression, string keyType, IPgpDigestCalculatorProvider digestProvider) {
		SecretKeyPacket secretKeyPacket;
		if (keyType.Equals("ecc")) {
			IBcpgKey basePubKey = GetECCBasePublicKey(expression);
			if (pubKey != null) {
				AssertEccPublicKeyMath(basePubKey, pubKey);
			}
			else {
				PublicKeyPacket pubPacket = null;
				if (basePubKey is EdDsaPublicBcpgKey) {
					pubPacket = new PublicKeyPacket((global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag)(IPublicKeyAlgorithmTags.EddsaLegacy), Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(new Date()), basePubKey);
				}
				else if (basePubKey is ECPublicBcpgKey) {
					pubPacket = new PublicKeyPacket((global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag)(IPublicKeyAlgorithmTags.Ecdsa), Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(new Date()), basePubKey);
				}
				pubKey = new PgpPublicKey(pubPacket, fingerPrintCalculator);
			}
			secretKeyPacket = GetSecKeyPacket(pubKey, keyProtectionRemoverFactory, maxDepth, type, expression, digestProvider, eccLabels, new IGetSecKeyDataOperation_5(expression));
		}
		else if (keyType.Equals("dsa")) {
			pubKey = GetPublicKey(fingerPrintCalculator, pubKey, expression, IPublicKeyAlgorithmTags.Dsa, dsaBigIntegers, new IgetPublicKeyOperation_6());
			secretKeyPacket = GetSecKeyPacket(pubKey, keyProtectionRemoverFactory, maxDepth, type, expression, digestProvider, dsaLabels, new IGetSecKeyDataOperation_7());
		}
		else if (keyType.Equals("elg")) {
			pubKey = GetPublicKey(fingerPrintCalculator, pubKey, expression, IPublicKeyAlgorithmTags.ElgamalEncrypt, elgBigIntegers, new IgetPublicKeyOperation_8());
			secretKeyPacket = GetSecKeyPacket(pubKey, keyProtectionRemoverFactory, maxDepth, type, expression, digestProvider, elgLabels, new IGetSecKeyDataOperation_9());
		}
		else if (keyType.Equals("rsa")) {
			// TODO: type of RSA key?
			pubKey = GetPublicKey(fingerPrintCalculator, pubKey, expression, IPublicKeyAlgorithmTags.RsaGeneral, rsaBigIntegers, new IgetPublicKeyOperation_10());
			secretKeyPacket = GetSecKeyPacket(pubKey, keyProtectionRemoverFactory, maxDepth, type, expression, digestProvider, rsaLabels, new IGetSecKeyDataOperation_11());
		}
		else {
			throw new PgpException("unknown key type: " + keyType);
		}
		return new IPublicKeyAlgorithmTags[] { secretKeyPacket, pubKey };
	}

	internal partial interface IgetPublicKeyOperation {
		IBcpgKey GetBasePublicKey(BigInteger[] bigIntegers);

		void AssertPublicKeyMatch(IBcpgKey key1, IBcpgKey key2);
	}

	private static PgpPublicKey GetPublicKey(IKeyFingerPrintCalculator fingerPrintCalculator, PgpPublicKey pubKey, SExpression expression, int publicKeyAlgorithmTags, string[] bigIntegerLabels, SExprParser.IgetPublicKeyOperation operation) {
		int flag = 0;
		int flag_break = (1 << bigIntegerLabels.Length) - 1;
		BigInteger[] bigIntegers = new BigInteger[bigIntegerLabels.Length];
		List<object> values = expression.Values;
		for (int vi = 0; vi != values.Size(); vi++) {
			object item = values.Get(vi);
			if (item is SExpression) {
				SExpression exp = (SExpression)item;
				string str = exp.GetString(0);
				for (int i = 0; i < bigIntegerLabels.Length; ++i) {
					if ((flag & (1 << i)) == 0 && str.Equals(bigIntegerLabels[i])) {
						bigIntegers[i] = BigIntegers.FromUnsignedByteArray(exp.GetBytes(1));
						flag |= 1 << i;
						if (flag == flag_break) {
							break;
						}
					}
				}
			}
		}
		if (flag != flag_break) {
			throw new System.ArgumentException("The public key should not be null");
		}
		IBcpgKey basePubKey = operation.GetBasePublicKey(bigIntegers);
		if (pubKey != null) {
			operation.AssertPublicKeyMatch(basePubKey, pubKey.PublicKeyPacket.Key);
		}
		else {
			pubKey = new PgpPublicKey(new PublicKeyPacket((global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag)(publicKeyAlgorithmTags), Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(new Date()), basePubKey), fingerPrintCalculator);
		}
		return pubKey;
	}

	internal partial interface IGetSecKeyDataOperation {
		byte[] GetSecKeyData(SExpression keyIn);
	}

	internal sealed class IGetSecKeyDataOperationLambda(System.Func<SExpression, byte[]> body) : IGetSecKeyDataOperation {
		public byte[] GetSecKeyData(SExpression a0) {
			return body(a0);
		}
	}

	private static SecretKeyPacket GetSecKeyPacket(PgpPublicKey pubKey, IPbeProtectionRemoverFactory keyProtectionRemoverFactory, int maxDepth, int type, SExpression expression, IPgpDigestCalculatorProvider digestProvider, Map<int?, string[]> labels, SExprParser.IGetSecKeyDataOperation operation) {
		byte[] secKeyData = null;
		S2k s2K = null;
		byte[] nonce = null;
		SExpression keyIn;
		if (type != SExprParser.IProtectionFormatTypeTags.ShadowedPrivateKey) {
			if (type == SExprParser.IProtectionFormatTypeTags.ProtectedPrivateKey) {
				SExpression protectedKey = expression.GetExpressionWithLabel("protected");
				if (protectedKey == null) {
					throw new System.ArgumentException(type + " does not have protected block");
				}
				string protectionStr = protectedKey.GetString(1);
				int protection = GetProtectionMode(protectionStr);
				if (protection == SExprParser.IProtectionModeTags.OPENPGP_S2K3_OCB_AES || protection == SExprParser.IProtectionModeTags.OPENPGP_S2K3_SHA1_AES_CBC) {
					byte[] data;
					SExpression protectionKeyParameters = protectedKey.GetExpression(2);
					SExpression s2kParams = protectionKeyParameters.GetExpression(0);
					// TODO select correct hash
					s2K = new S2k((global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(PgpUtil.GetDigestIDForName(s2kParams.GetString(0))), s2kParams.GetBytes(1), s2kParams.GetInt(2));
					nonce = protectionKeyParameters.GetBytes(1);
					PbeSecretKeyDecryptor keyDecryptor = keyProtectionRemoverFactory.CreateDecryptor(protectionStr);
					byte[] key = keyDecryptor.MakeKeyFromPassPhrase(ISymmetricKeyAlgorithmTags.Aes128, s2K);
					byte[] keyData = protectedKey.GetBytes(3);
					if (protection == SExprParser.IProtectionModeTags.OPENPGP_S2K3_SHA1_AES_CBC) {
						data = keyDecryptor.RecoverKeyData(ISymmetricKeyAlgorithmTags.Aes128, key, nonce, keyData, 0, keyData.Length);
						keyIn = SExpression.ParseCanonical(new ByteArrayInputStream(data), maxDepth);
						if (digestProvider != null) {
							IPgpDigestCalculator digestCalculator = digestProvider.Get(IHashAlgorithmTags.Sha1);
							OutputStream dOut = digestCalculator.OutputStream;
							byte[] aad = SExpression.BuildExpression(expression, keyIn.GetExpression(0), (string[])labels.Get(Integers.ValueOf(protection))).ToCanonicalForm();
							dOut.Write(aad);
							byte[] check = digestCalculator.Digest;
							byte[] hashBytes = keyIn.GetExpression(1).GetBytes(2);
							if (!Arrays.ConstantTimeAreEqual(check, hashBytes)) {
								throw new PgpException("checksum on protected data failed in SExpr");
							}
						}
						keyIn = keyIn.GetExpression(0);
					}
					else {
						string[] filter = (string[])labels.Get(Integers.ValueOf(protection));
						if (filter == null) {
							// TODO could not get client to generate protected elgamal keys
							throw new System.InvalidOperationException("no decryption support for protected elgamal keys");
						}
						byte[] aad = SExpression.BuildExpression(expression, filter).ToCanonicalForm();
						data = ((PgpSecretKeyDecryptorWithAad)keyDecryptor).RecoverKeyData(ISymmetricKeyAlgorithmTags.Aes128, key, nonce, aad, keyData, 0, keyData.Length);
						keyIn = SExpression.ParseCanonical(new ByteArrayInputStream(data), maxDepth).GetExpression(0);
					}
				}
				else {
					// openpgp-native is not supported for now
					throw new PgpException("unsupported protection type " + protectedKey.GetString(1));
				}
			}
			else {
				keyIn = expression;
			}
			secKeyData = operation.GetSecKeyData(keyIn);
		}
		return new SecretKeyPacket(pubKey.PublicKeyPacket, (global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(ISymmetricKeyAlgorithmTags.Null), s2K, nonce, secKeyData);
	}

	private static IBcpgKey GetECCBasePublicKey(SExpression expression) {
		byte[] qoint = null;
		string curve = null;
		int flag = 0;
		List<object> values = expression.Values;
		for (int vi = 0; vi != values.Size(); vi++) {
			object item = values.Get(vi);
			if (item is SExpression) {
				SExpression exp = (SExpression)item;
				string label = exp.GetString(0);
				if (label.Equals("curve")) {
					curve = exp.GetString(1);
					flag |= 1;
				}
				else if (label.Equals("q")) {
					qoint = exp.GetBytes(1);
					flag |= 2;
				}
				if (flag == 3) {
					break;
				}
			}
		}
		if (flag != 3) {
			throw new System.ArgumentException("no curve expression");
		}
		else if (curve.StartsWithOrdinal("NIST")) {
			curve = curve.Substring("NIST".Length).TrimAscii();
		}
		string curve_lowercase = global::Org.BouncyCastle.Utilities.Strings.ToLowerCase(curve);
		if (curve_lowercase.Equals("ed25519")) {
			return new EdDsaPublicBcpgKey(IEdECObjectIdentifiers.id_Ed25519, new BigInteger(1, qoint));
		}
		else if (curve_lowercase.Equals("ed448")) {
			return new EdDsaPublicBcpgKey(IEdECObjectIdentifiers.id_Ed448, new BigInteger(1, qoint));
		}
		else {
			DerObjectIdentifier oid = ECNamedCurveTable.GetOid(curve);
			X9ECParametersHolder holder = CustomNamedCurves.GetByNameLazy(curve);
			if (holder == null && oid != null) {
				holder = TeleTrusTNamedCurves.GetByOidLazy(oid);
			}
			if (holder == null) {
				throw new System.InvalidOperationException("unable to resolve parameters for " + curve);
			}
			ECPoint pnt = holder.Curve.DecodePoint(qoint);
			return new ECDsaPublicBcpgKey(oid, pnt);
		}
	}

	private static void AssertEccPublicKeyMath(IBcpgKey key1, PgpPublicKey key2) {
		if (key1 is ECDsaPublicBcpgKey) {
			ECPublicBcpgKey assocPubKey = (ECPublicBcpgKey)key2.PublicKeyPacket.Key;
			if (!((ECDsaPublicBcpgKey)key1).CurveOid.Equals(assocPubKey.CurveOid) || !((ECDsaPublicBcpgKey)key1).EncodedPoint.Equals(assocPubKey.EncodedPoint)) {
				throw new PgpException("passed in public key does not match secret key");
			}
		}
		else if (key1 is EdDsaPublicBcpgKey) {
			EdDsaPublicBcpgKey assocPubKey = (EdDsaPublicBcpgKey)key2.PublicKeyPacket.Key;
			DerObjectIdentifier curveOID = NormalizeEdwardsCurve(((EdDsaPublicBcpgKey)key1).CurveOid);
			if (!curveOID.Equals(NormalizeEdwardsCurve(assocPubKey.CurveOid)) || !((EdDsaPublicBcpgKey)key1).EncodedPoint.Equals(assocPubKey.EncodedPoint)) {
				throw new PgpException("passed in public key does not match secret key");
			}
		}
		else {
			throw new PgpException("unknown key type: " + (key1 != null ? key1.GetType().GetName() : "null"));
		}
	}

	/// <summary>
	/// GnuPG key files name the curve, but a version 4 public key packet identifies Ed25519 by the legacy
	/// OID 1.3.6.1.4.1.11591.15.1 (RFC 9580 sec. 9.2) rather than by the one of RFC 8410.
	/// </summary>
	private static DerObjectIdentifier NormalizeEdwardsCurve(DerObjectIdentifier curveOID) {
		return IGnuObjectIdentifiers.Ed25519.Equals(curveOID) ? IEdECObjectIdentifiers.id_Ed25519 : curveOID;
	}

	public static int GetProtectionType(string str) {
		if (str.Equals("private-key")) {
			return SExprParser.IProtectionFormatTypeTags.PrivateKey;
		}
		else if (str.Equals("protected-private-key")) {
			return SExprParser.IProtectionFormatTypeTags.ProtectedPrivateKey;
		}
		else if (str.Equals("shadowed-private-key")) {
			return SExprParser.IProtectionFormatTypeTags.ShadowedPrivateKey;
		}
		// The other two types are not supported for now
		return -1;
	}

	private static int GetProtectionMode(string str) {
		if (str.Equals("openpgp-s2k3-sha1-aes-cbc")) {
			return SExprParser.IProtectionModeTags.OPENPGP_S2K3_SHA1_AES_CBC;
		}
		else if (str.Equals("openpgp-s2k3-ocb-aes")) {
			return SExprParser.IProtectionModeTags.OPENPGP_S2K3_OCB_AES;
		}
		// The other mode is not supported for now
		return -1;
	}
}
