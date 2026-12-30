using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1
{
    partial class DerOctetString
    {

        /// <summary>Create a new <see cref="DerOctetString"/>.</summary>
        /// <param name="obj">The object.</param>
        public DerOctetString(IAsn1Convertible obj)
            : this(obj.ToAsn1Object())
        {
        }
    }
}
