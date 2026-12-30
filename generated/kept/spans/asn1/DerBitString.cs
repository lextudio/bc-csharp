using System;
using System.Diagnostics;
using System.IO;
using System.Text;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Asn1 {
partial class DerBitString {
	public DerBitString(ReadOnlySpan<byte> data, int padBits) : this(data.ToArray(), padBits) { }
}
}
