using System;
namespace Org.BouncyCastle.Asn1 {
partial class BerBitString {
	public BerBitString(ReadOnlySpan<byte> data, int padBits) : this(data.ToArray(), padBits) { }
}
}
