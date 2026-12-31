namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Base interface for mapping from an alphabet to a set of indexes
/// suitable for use with FPE.
/// </summary>
public partial interface IAlphabetMapper {
	/// <summary>Return the number of characters in the alphabet.</summary>
	/// <returns>the radix for the alphabet.</returns>
	int Radix { get; }

	/// <summary>
	/// Return the passed in char[] as a byte array of indexes (indexes
	/// can be more than 1 byte)
	/// </summary>
	/// <param name="input">characters to be mapped.</param>
	/// <returns>an index array.</returns>
	byte[] ConvertToIndexes(char[] input);

	/// <summary>Return a char[] for this alphabet based on the indexes passed.</summary>
	/// <param name="input">input array of indexes.</param>
	/// <returns>an array of char corresponding to the index values.</returns>
	char[] ConvertToChars(byte[] input);
}
