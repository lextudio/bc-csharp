namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/// <summary>Interface for a converter that produces a byte encoding for a char array.</summary>
public partial interface ICharToByteConverter {
	/// <summary>Return the type of the conversion.</summary>
	/// <returns>a type name for the conversion.</returns>
	string GetType() {
		throw new System.NotSupportedException();
	}

	/// <summary>Return a byte encoded representation of the passed in password.</summary>
	/// <param name="password">the characters to encode.</param>
	/// <returns>a byte encoding of password.</returns>
	byte[] Convert(char[] password);
}
