namespace Org.BouncyCastle.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using IAlphabetMapper = Org.BouncyCastle.Crypto.IAlphabetMapper;

/// <summary>
/// A basic alphabet mapper that just creates a mapper based on the
/// passed in array of characters.
/// </summary>
public partial class BasicAlphabetMapper : IAlphabetMapper {
	private Map<char?, int?> indexMap = new HashMap<char?, int?>();

	private Map<int?, char?> charMap = new HashMap<int?, char?>();

	/// <summary>Base constructor.</summary>
	/// <param name="alphabet">a String of characters making up the alphabet.</param>
	public BasicAlphabetMapper(string alphabet) : this(alphabet.ToCharArray()) {
	}

	/// <summary>Base constructor.</summary>
	/// <param name="alphabet">an array of characters making up the alphabet.</param>
	public BasicAlphabetMapper(char[] alphabet) {
		for (int i = 0; i != alphabet.Length; i++) {
			if (indexMap.ContainsKey(alphabet[i])) {
				throw new System.ArgumentException("duplicate key detected in alphabet: " + alphabet[i]);
			}
			indexMap.Put(alphabet[i], i);
			charMap.Put(i, alphabet[i]);
		}
	}

	public virtual int Radix {
		get {
			return indexMap.Size();
		}
	}

	public virtual byte[] ConvertToIndexes(char[] input) {
		byte[] @out;
		if (indexMap.Size() <= 256) {
			@out = new byte[input.Length];
			for (int i = 0; i != input.Length; i++) {
				@out[i] = indexMap.Get(input[i]).ByteValue();
			}
		}
		else {
			@out = new byte[input.Length * 2];
			for (int i = 0; i != input.Length; i++) {
				int idx = indexMap.Get(input[i]).Value;
				@out[i * 2] = (byte)((idx >> 8) & 0xff);
				@out[i * 2 + 1] = (byte)(idx & 0xff);
			}
		}
		return @out;
	}

	public virtual char[] ConvertToChars(byte[] input) {
		char[] @out;
		if (charMap.Size() <= 256) {
			@out = new char[input.Length];
			for (int i = 0; i != input.Length; i++) {
				@out[i] = charMap.Get(input[i] & 0xff).Value;
			}
		}
		else {
			if ((input.Length & 0x1) != 0) {
				throw new System.ArgumentException("two byte radix and input string odd length");
			}
			@out = new char[input.Length / 2];
			for (int i = 0; i != input.Length; i += 2) {
				@out[i / 2] = charMap.Get((((sbyte)input[i] << 8) & 0xff00) | (input[i + 1] & 0xff)).Value;
			}
		}
		return @out;
	}
}
