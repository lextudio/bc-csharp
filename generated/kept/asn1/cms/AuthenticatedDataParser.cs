using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class AuthenticatedDataParser
    {

        /// <summary>Return the enapsulated content info.</summary>
        public ContentInfoParser GetEnapsulatedContentInfo()
        {
            if (nextObject == null)
            {
                nextObject = seq.ReadObject();
            }

            if (nextObject != null)
            {
                IAsn1SequenceParser o = (IAsn1SequenceParser)nextObject;
                nextObject = null;
                return new ContentInfoParser(o);
            }

            return null;
        }
    }
}
