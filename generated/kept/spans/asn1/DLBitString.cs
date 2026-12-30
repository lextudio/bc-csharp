using System;
namespace Org.BouncyCastle.Asn1 {
partial class DLBitString {
	public DLBitString(ReadOnlySpan<byte> data, int padBits) : this(data.ToArray(), padBits) { }
}
}
