namespace Org.BouncyCastle.Utilities;

using Org.BouncyCastle.Sharpen;

/// <summary>An interface defining a list of strings.</summary>
public partial interface IStringList : IIterable<string> {
	/// <summary>Add a String to the list.</summary>
	/// <param name="s">the String to add.</param>
	/// <returns>true</returns>
	bool Add(string s);

	/// <summary>Get the string at index index.</summary>
	/// <param name="index">the index position of the String of interest.</param>
	/// <returns>the String at position index.</returns>
	string Get(int index);

	int Size();

	/// <summary>Return the contents of the list as an array.</summary>
	/// <returns>an array of String.</returns>
	string[] ToStringArray();

	/// <summary>
	/// Return a section of the contents of the list. If the list is too short the array is filled with nulls.
	/// </summary>
	/// <param name="from">the initial index of the range to be copied, inclusive</param>
	/// <param name="to">the final index of the range to be copied, exclusive.</param>
	/// <returns>an array of length to - from</returns>
	string[] ToStringArray(int from, int to);
}
