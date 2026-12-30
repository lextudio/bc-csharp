using System;
namespace Org.BouncyCastle.Asn1.X509 {
partial class AltSignatureValue {
	public AltSignatureValue(ReadOnlySpan<byte> signature) : this(signature.ToArray()) { }
}
}
