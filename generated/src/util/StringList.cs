namespace Org.BouncyCastle.Utilities;

using Org.BouncyCastle.Sharpen;

/*
 * An interface defining a list of strings.
 */
public partial interface IStringList : IIterable<string> {
	/*
	 * Add a String to the list.
	 *
	 * @param s the String to add.
	 * @return true
	 */
	bool Add(string s);

	/*
	 * Get the string at index index.
	 *
	 * @param index the index position of the String of interest.
	 * @return the String at position index.
	 */
	string Get(int index);

	int Size();

	/*
	 * Return the contents of the list as an array.
	 *
	 * @return an array of String.
	 */
	string[] ToStringArray();

	/*
	 * Return a section of the contents of the list. If the list is too short the array is filled with nulls.
	 *
	 * @param from the initial index of the range to be copied, inclusive
	 * @param to the final index of the range to be copied, exclusive.
	 * @return an array of length to - from
	 */
	string[] ToStringArray(int from, int to);
}
