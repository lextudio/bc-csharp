using System;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Asn1 {
partial class BerOctetString {
	internal BerOctetString(ReadOnlySpan<byte> contents) : this(contents.ToArray()) { }
}
}
