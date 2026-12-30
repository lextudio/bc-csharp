using System;
using System.IO;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;
namespace Org.BouncyCastle.Asn1 {
partial class Asn1OctetString {
	internal Asn1OctetString(ReadOnlySpan<byte> contents) : this(contents.ToArray()) { }
}
}
