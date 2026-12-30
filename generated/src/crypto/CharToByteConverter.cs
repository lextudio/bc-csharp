namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/*
 * Interface for a converter that produces a byte encoding for a char array.
 */
public partial interface ICharToByteConverter {
	/*
	 * Return the type of the conversion.
	 *
	 * @return a type name for the conversion.
	 */
	string GetType() {
		throw new System.NotSupportedException();
	}

	/*
	 * Return a byte encoded representation of the passed in password.
	 *
	 * @param password the characters to encode.
	 * @return a byte encoding of password.
	 */
	byte[] Convert(char[] password);
}
