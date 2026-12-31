namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using GnuExtendedS2k = Org.BouncyCastle.Bcpg.GnuExtendedS2k;
using S2k = Org.BouncyCastle.Bcpg.S2k;

/// <summary>
/// Secret key encryptor that allows to represent a secret key embedded
/// on a smartcard, using GNU S2K extensions.
/// </summary>
/// <remarks>
/// This extension is documented on GnuPG documentation DETAILS file,
/// section "GNU extensions to the S2K algorithm".
/// </remarks>
public partial class GnuDivertToCardSecretKeyEncryptor : PbeSecretKeyEncryptor {
	private byte[] serial;

	public GnuDivertToCardSecretKeyEncryptor(IPgpDigestCalculator s2kDigestCalculator, byte[] serial) : base(0, s2kDigestCalculator, 0, null, null) {
		this.s2k = new GnuExtendedS2k(S2k.GnuProtectionModeDivertToCard);
		this.serial = new byte[serial.Length + 1];
		this.serial[0] = (byte)serial.Length;
		JavaSystem.Arraycopy(serial, 0, this.serial, 1, serial.Length);
	}

	public override byte[] EncryptKeyData(byte[] key, byte[] keyData, int keyOff, int keyLen) {
		if (serial != null && serial.Length > 16) {
			byte[] result = new byte[17];
			JavaSystem.Arraycopy(serial, 0, result, 0, result.Length);
			return result;
		}
		return serial;
	}

	public override byte[] Key {
		get {
			return null;
		}
	}

	public override byte[] CipherIV {
		get {
			return new byte[0];
		}
	}
}
