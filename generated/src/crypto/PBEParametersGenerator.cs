namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;
using Strings = Org.BouncyCastle.Utilities.Strings;

/*
 * super class for all Password Based Encryption (PBE) parameter generator classes.
 */
public abstract partial class PbeParametersGenerator {
	protected byte[] mPassword;

	protected byte[] mSalt;

	protected int mIterationCount;

	/*
	 * base constructor.
	 */
	protected PbeParametersGenerator() {
	}

	/*
	 * initialise the PBE generator.
	 *
	 * @param password the password converted into bytes (see below).
	 * @param salt the salt to be mixed with the password.
	 * @param iterationCount the number of iterations the "mixing" function
	 * is to be applied for.
	 */
	public virtual void Init(byte[] password, byte[] salt, int iterationCount) {
		this.mPassword = password;
		this.mSalt = salt;
		this.mIterationCount = iterationCount;
	}

	/*
	 * return the password byte array.
	 *
	 * @return the password byte array.
	 */
	public virtual byte[] Password {
		get {
			return mPassword;
		}
	}

	/*
	 * return the salt byte array.
	 *
	 * @return the salt byte array.
	 */
	public virtual byte[] Salt {
		get {
			return mSalt;
		}
	}

	/*
	 * return the iteration count.
	 *
	 * @return the iteration count.
	 */
	public virtual int IterationCount {
		get {
			return mIterationCount;
		}
	}

	/*
	 * generate derived parameters for a key of length keySize.
	 *
	 * @param keySize the length, in bits, of the key required.
	 * @return a parameters object representing a key.
	 */
	public abstract ICipherParameters GenerateDerivedParameters(int keySize);

	/*
	 * generate derived parameters for a key of length keySize, and
	 * an initialisation vector (IV) of length ivSize.
	 *
	 * @param keySize the length, in bits, of the key required.
	 * @param ivSize the length, in bits, of the iv required.
	 * @return a parameters object representing a key and an IV.
	 */
	public abstract ICipherParameters GenerateDerivedParameters(int keySize, int ivSize);

	/*
	 * generate derived parameters for a key of length keySize, specifically
	 * for use with a MAC.
	 *
	 * @param keySize the length, in bits, of the key required.
	 * @return a parameters object representing a key.
	 */
	public abstract ICipherParameters GenerateDerivedMacParameters(int keySize);

	/*
	 * converts a password to a byte array according to the scheme in
	 * PKCS5 (ascii, no padding)
	 *
	 * @param password a character array representing the password.
	 * @return a byte array representing the password.
	 */
	public static byte[] Pkcs5PasswordToBytes(char[] password) {
		if (password != null) {
			byte[] bytes = new byte[password.Length];
			for (int i = 0; i != bytes.Length; i++) {
				bytes[i] = (byte)password[i];
			}
			return bytes;
		}
		else {
			return new byte[0];
		}
	}

	/*
	 * converts a password to a byte array according to the scheme in
	 * PKCS5 (UTF-8, no padding)
	 *
	 * @param password a character array representing the password.
	 * @return a byte array representing the password.
	 */
	public static byte[] Pkcs5PasswordToUtf8Bytes(char[] password) {
		if (password != null) {
			return Strings.ToUtf8ByteArray(password);
		}
		else {
			return new byte[0];
		}
	}

	/*
	 * converts a password to a byte array according to the scheme in
	 * PKCS12 (unicode, big endian, 2 zero pad bytes at the end).
	 *
	 * @param password a character array representing the password.
	 * @return a byte array representing the password.
	 */
	public static byte[] Pkcs12PasswordToBytes(char[] password) {
		if (password != null && password.Length > 0) {
			// +1 for extra 2 pad bytes.
			byte[] bytes = new byte[(password.Length + 1) * 2];
			for (int i = 0; i != password.Length; i++) {
				bytes[i * 2] = (byte)(password[i] >>> 8);
				bytes[i * 2 + 1] = (byte)password[i];
			}
			return bytes;
		}
		else {
			return new byte[0];
		}
	}
}
