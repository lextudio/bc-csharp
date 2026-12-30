namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

/*
 * Blake3 Parameters.
 */
public partial class Blake3Parameters : ICipherParameters {
	/*
	 * The key length.
	 */
	private const int KEYLEN = 32;

	/*
	 * The key.
	 */
	private byte[] theKey;

	/*
	 * The context.
	 */
	private byte[] theContext;

	/*
	 * Create a key parameter.
	 * @param pContext the context
	 * @return the parameter
	 */
	public static Blake3Parameters Context(byte[] pContext) {
		if (pContext == null) {
			throw new System.ArgumentException("Invalid context");
		}
		Blake3Parameters myParams = new Blake3Parameters();
		myParams.theContext = Arrays.Clone(pContext);
		return myParams;
	}

	/*
	 * Create a key parameter.
	 * @param pKey the key
	 * @return the parameter
	 */
	public static Blake3Parameters Key(byte[] pKey) {
		if (pKey == null || pKey.Length != KEYLEN) {
			throw new System.ArgumentException("Invalid keyLength");
		}
		Blake3Parameters myParams = new Blake3Parameters();
		myParams.theKey = Arrays.Clone(pKey);
		return myParams;
	}

	/*
	 * Obtain the key.
	 * @return the key
	 */
	public virtual byte[] GetKey() {
		return Arrays.Clone(theKey);
	}

	/*
	 * Clear the key bytes.
	 */
	public virtual void ClearKey() {
		Arrays.Fill(theKey, unchecked((byte)(0)));
	}

	/*
	 * Obtain the salt.
	 * @return the salt
	 */
	public virtual byte[] GetContext() {
		return Arrays.Clone(theContext);
	}
}
