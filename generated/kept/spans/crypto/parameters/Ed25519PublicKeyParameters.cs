using System;
using System.IO;
using Org.BouncyCastle.Math.EC.Rfc8032;
using Org.BouncyCastle.Utilities.IO;
namespace Org.BouncyCastle.Crypto.Parameters {
partial class Ed25519PublicKeyParameters {
	public Ed25519PublicKeyParameters(ReadOnlySpan<byte> buf) : this(buf.ToArray()) { }
}
}
