namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

/// <summary>Blake3 Parameters.</summary>
public partial class Blake3Parameters : ICipherParameters {
	/// <summary>The key length.</summary>
	private const int KEYLEN = 32;

	/// <summary>The key.</summary>
	private byte[] theKey;

	/// <summary>The context.</summary>
	private byte[] theContext;

	/// <summary>Create a key parameter.</summary>
	/// <param name="pContext">the context</param>
	/// <returns>the parameter</returns>
	public static Blake3Parameters Context(byte[] pContext) {
		if (pContext == null) {
			throw new System.ArgumentException("Invalid context");
		}
		Blake3Parameters myParams = new Blake3Parameters();
		myParams.theContext = Arrays.Clone(pContext);
		return myParams;
	}

	/// <summary>Create a key parameter.</summary>
	/// <param name="pKey">the key</param>
	/// <returns>the parameter</returns>
	public static Blake3Parameters Key(byte[] pKey) {
		if (pKey == null || pKey.Length != KEYLEN) {
			throw new System.ArgumentException("Invalid keyLength");
		}
		Blake3Parameters myParams = new Blake3Parameters();
		myParams.theKey = Arrays.Clone(pKey);
		return myParams;
	}

	/// <summary>Obtain the key.</summary>
	/// <returns>the key</returns>
	public virtual byte[] GetKey() {
		return Arrays.Clone(theKey);
	}

	/// <summary>Clear the key bytes.</summary>
	public virtual void ClearKey() {
		Arrays.Fill(theKey, unchecked((byte)(0)));
	}

	/// <summary>Obtain the salt.</summary>
	/// <returns>the salt</returns>
	public virtual byte[] GetContext() {
		return Arrays.Clone(theContext);
	}
}
