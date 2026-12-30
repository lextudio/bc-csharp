using System;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Asn1 {
partial class DerOctetString {
	internal DerOctetString(ReadOnlySpan<byte> contents) : this(contents.ToArray()) { }
}
}
