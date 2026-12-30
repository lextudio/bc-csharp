using System;
namespace Org.BouncyCastle.Asn1.X509 {
partial class SubjectPublicKeyInfo {
	public SubjectPublicKeyInfo(AlgorithmIdentifier algID, ReadOnlySpan<byte> publicKey) : this(algID, publicKey.ToArray()) { }
}
}
