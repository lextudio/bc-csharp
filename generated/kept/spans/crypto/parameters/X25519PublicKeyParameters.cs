using System;
using System.IO;
using Org.BouncyCastle.Math.EC.Rfc7748;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.IO;
namespace Org.BouncyCastle.Crypto.Parameters {
partial class X25519PublicKeyParameters {
	public X25519PublicKeyParameters(ReadOnlySpan<byte> buf) : this(buf.ToArray()) { }
}
}
