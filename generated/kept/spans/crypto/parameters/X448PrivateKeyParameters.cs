using System;
using System.IO;
using Org.BouncyCastle.Math.EC.Rfc7748;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.IO;
namespace Org.BouncyCastle.Crypto.Parameters {
partial class X448PrivateKeyParameters {
	public X448PrivateKeyParameters(ReadOnlySpan<byte> buf) : this(buf.ToArray()) { }
}
}
