namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using BufferedBlockCipher = Org.BouncyCastle.Crypto.BufferedBlockCipher;
using CfbBlockCipher = Org.BouncyCastle.Crypto.Modes.CfbBlockCipher;
using CipherInputStream = Org.BouncyCastle.Crypto.Io.CipherInputStream;
using CryptlibObjectIdentifiers = Org.BouncyCastle.Asn1.Cryptlib.CryptlibObjectIdentifiers;
using CustomNamedCurves = Org.BouncyCastle.Crypto.EC.CustomNamedCurves;
using DefaultBufferedBlockCipher = Org.BouncyCastle.Crypto.DefaultBufferedBlockCipher;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECNamedCurveTable = Org.BouncyCastle.Asn1.X9.ECNamedCurveTable;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using IEdECObjectIdentifiers = Org.BouncyCastle.Asn1.EdEC.IEdECObjectIdentifiers;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using IPgpDataDecryptor = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDataDecryptor;
using IPgpDigestCalculator = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDigestCalculator;
using IRawAgreement = Org.BouncyCastle.Crypto.IRawAgreement;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using OpenPgpCfbBlockCipher = Org.BouncyCastle.Crypto.Modes.OpenPgpCfbBlockCipher;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using X9ECParameters = Org.BouncyCastle.Asn1.X9.X9ECParameters;

public partial class BcUtil {
	internal static BufferedBlockCipher CreateStreamCipher(bool forEncryption, IBlockCipher engine, bool withIntegrityPacket, byte[] key) {
		BufferedBlockCipher c;
		if (withIntegrityPacket) {
			c = new DefaultBufferedBlockCipher(CfbBlockCipher.NewInstance(engine, engine.GetBlockSize() * 8));
		}
		else {
			c = new DefaultBufferedBlockCipher(new OpenPgpCfbBlockCipher(engine));
		}
		KeyParameter keyParameter = new KeyParameter(key);
		if (withIntegrityPacket) {
			c.Init(forEncryption, new ParametersWithIV(keyParameter, new byte[engine.GetBlockSize()]));
		}
		else {
			c.Init(forEncryption, keyParameter);
		}
		return c;
	}

	internal sealed class IPgpDataDecryptor_1 : IPgpDataDecryptor {
		internal IPgpDataDecryptor_1(BufferedBlockCipher val_c) {
			this.val_c = val_c;
		}

		public InputStream GetInputStream(InputStream @in) {
			return new CipherInputStream(@in, val_c);
		}

		public int BlockSize {
			get {
				return val_c.BlockSize;
			}
		}

		public IPgpDigestCalculator IntegrityCalculator {
			get {
				return new Sha1pgpDigestCalculator();
			}
		}

		internal readonly BufferedBlockCipher val_c;
	}

	/// <summary>
	/// Create a new OpenPGP v4 data decryptor.
	/// This decryptor can handle Symmetrically Encrypted Data (SED) and v1 Symmetrically Encrypted Integrity-Protected
	/// Data (SEIPD) packets.
	/// For AEAD packets, see <c>BcAEADUtil.createOpenPgpV5DataDecryptor(AEADEncDataPacket, PGPSessionKey)</c> and
	/// <c>BcAEADUtil.createOpenPgpV6DataDecryptor(SymmetricEncIntegrityPacket, PGPSessionKey)</c>.
	/// </summary>
	/// <param name="withIntegrityPacket">
	/// if true, the data is contained in a SEIPD v1 packet, if false it is contained in a
	///                            SED packet.
	/// </param>
	/// <param name="engine">decryption engine</param>
	/// <param name="key">decryption key</param>
	/// <returns>decryptor</returns>
	public static IPgpDataDecryptor CreateDataDecryptor(bool withIntegrityPacket, IBlockCipher engine, byte[] key) {
		BufferedBlockCipher c = CreateStreamCipher(false, engine, withIntegrityPacket, key);
		return new IPgpDataDecryptor_1(c);
	}

	public static BufferedBlockCipher CreateSymmetricKeyWrapper(bool forEncryption, IBlockCipher engine, byte[] key, byte[] iv) {
		BufferedBlockCipher c = new DefaultBufferedBlockCipher(CfbBlockCipher.NewInstance(engine, engine.GetBlockSize() * 8));
		c.Init(forEncryption, new ParametersWithIV(new KeyParameter(key), iv));
		return c;
	}

	internal static byte[] ProcessBufferedBlockCipher(bool forEncryption, IBlockCipher engine, byte[] key, byte[] iv, byte[] msg, int msgOff, int msgLen) {
		BufferedBlockCipher cipher = CreateSymmetricKeyWrapper(forEncryption, engine, key, iv);
		byte[] @out = new byte[msgLen];
		int len = cipher.ProcessBytes(msg, msgOff, msgLen, @out, 0);
		len += cipher.DoFinal(@out, len);
		return @out;
	}

	internal static X9ECParameters GetX9Parameters(DerObjectIdentifier curveOID) {
		X9ECParameters x9 = CustomNamedCurves.GetByOid(curveOID);
		if (x9 == null) {
			x9 = ECNamedCurveTable.GetByOid(curveOID);
		}
		return x9;
	}

	internal static ECPoint DecodePoint(BigInteger encodedPoint, ECCurve curve) {
		return curve.DecodePoint(BigIntegers.AsUnsignedByteArray(encodedPoint));
	}

	internal static byte[] GetSecret(IRawAgreement agreement, AsymmetricKeyParameter privKey, AsymmetricKeyParameter ephPub) {
		agreement.Init(privKey);
		byte[] secret = new byte[agreement.AgreementSize];
		agreement.CalculateAgreement(ephPub, secret, 0);
		return secret;
	}

	internal static bool IsX25519(DerObjectIdentifier curveID) {
		return curveID.Equals(CryptlibObjectIdentifiers.curvey25519) || curveID.Equals(IEdECObjectIdentifiers.id_X25519);
	}
}
