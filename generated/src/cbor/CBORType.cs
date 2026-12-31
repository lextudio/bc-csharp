namespace Org.BouncyCastle.Cbor;

using Org.BouncyCastle.Sharpen;

/// <summary>CBOR major type constants, as defined in Section 3.1 of RFC 8949.</summary>
public sealed partial class CborType {
	/// <summary>Major type 0: an unsigned integer in the range 0 to 2^64-1.</summary>
	public const int UnsignedInteger = 0;

	/// <summary>Major type 1: a negative integer in the range -2^64 to -1.</summary>
	public const int NegativeInteger = 1;

	/// <summary>Major type 2: a byte string.</summary>
	public const int ByteString = 2;

	/// <summary>Major type 3: a text string encoded as UTF-8.</summary>
	public const int TextString = 3;

	/// <summary>Major type 4: an array of data items.</summary>
	public const int Array = 4;

	/// <summary>Major type 5: a map of pairs of data items.</summary>
	public const int Map = 5;

	/// <summary>Major type 6: a tagged data item.</summary>
	public const int Tag = 6;

	/// <summary>Major type 7: floating-point numbers and simple values (false, true, null, undefined).</summary>
	public const int Simple = 7;

	private CborType() {
	}
}
