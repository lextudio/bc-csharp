namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using AeadUtilities = Org.BouncyCastle.Bcpg.AeadUtilities;
using IAeadSecretKeyEncryptorBuilder = Org.BouncyCastle.Bcpg.OpenPgp.IAeadSecretKeyEncryptorBuilder;
using IPacketTags = Org.BouncyCastle.Bcpg.IPacketTags;
using IPgps2kCalculator = Org.BouncyCastle.Bcpg.OpenPgp.IPgps2kCalculator;
using PbeSecretKeyEncryptor = Org.BouncyCastle.Bcpg.OpenPgp.PbeSecretKeyEncryptor;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using PublicKeyPacket = Org.BouncyCastle.Bcpg.PublicKeyPacket;
using S2k = Org.BouncyCastle.Bcpg.S2k;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class BcAeadSecretKeyEncryptorBuilder : IAeadSecretKeyEncryptorBuilder {
	private int aeadAlgorithm;

	private int symmetricAlgorithm;

	private S2k.Argon2Params argon2Params;

	private SecureRandom random = new SecureRandom();

	public BcAeadSecretKeyEncryptorBuilder(int aeadAlgorithm, int symmetricAlgorithm, S2k.Argon2Params argon2Params) {
		this.aeadAlgorithm = aeadAlgorithm;
		this.symmetricAlgorithm = symmetricAlgorithm;
		this.argon2Params = argon2Params;
	}

	public virtual BcAeadSecretKeyEncryptorBuilder SetSecureRandom(SecureRandom random) {
		this.random = random;
		return this;
	}

	internal sealed class PbeSecretKeyEncryptor_1 : PbeSecretKeyEncryptor {
		internal PbeSecretKeyEncryptor_1(BcAeadSecretKeyEncryptorBuilder outer_, PublicKeyPacket val_pubKey, int base0_, int base1_, S2k.Argon2Params base2_, IPgps2kCalculator base3_, SecureRandom base4_, char[] base5_) : base(base0_, base1_, base2_, base3_, base4_, base5_) {
			this.outer_ = outer_;
			this.val_pubKey = val_pubKey;
			Init_();
		}

		internal byte[] iv;

		public override byte[] EncryptKeyData(byte[] key, byte[] keyData, int keyOff, int keyLen) {
			try {
				return BcAeadUtil.ProcessAeadKeyData(true, encAlgorithm, aeadAlgorithm, GetKey(), GetCipherIV(), ((int)val_pubKey.PacketTag) == IPacketTags.PUBLIC_KEY ? IPacketTags.SECRET_KEY : IPacketTags.SECRET_SUBKEY, val_pubKey.Version, keyData, keyOff, keyLen, val_pubKey.GetEncodedContents());
			}
			catch (System.IO.IOException e) {
				throw new PgpException("Exception AEAD protecting private key material", e);
			}
		}

		public override byte[] GetCipherIV() {
			return iv;
		}

		private void Init_() {
			{
				iv = new byte[AeadUtilities.GetIVLength((global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag)(aeadAlgorithm))];
				random.NextBytes(iv);
			}
		}

		internal readonly PublicKeyPacket val_pubKey;

		internal readonly BcAeadSecretKeyEncryptorBuilder outer_;
	}

	public virtual PbeSecretKeyEncryptor Build(char[] passphrase, PublicKeyPacket pubKey) {
		return new PbeSecretKeyEncryptor_1(this, pubKey, symmetricAlgorithm, aeadAlgorithm, argon2Params, new BcPgps2kCalculator(), random, passphrase);
	}
}
