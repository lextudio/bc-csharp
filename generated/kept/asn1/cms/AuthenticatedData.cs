using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class AuthenticatedData
    {

        /// <summary>Return an <see cref="AuthenticatedData"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="AuthenticatedData"/>.</returns>
        public static AuthenticatedData GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new AuthenticatedData(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        private static DerInteger CalculateVersionField(OriginatorInfo originatorInfo)
        {
            /*
             * IF (originatorInfo is present) AND
             *    ((any certificates with a type of other are present) OR
             *    (any crls with a type of other are present))
             * THEN version is 3
             * ELSE
             *    IF ((originatorInfo is present) AND
             *       (any version 2 attribute certificates are present))
             *    THEN version is 1
             *    ELSE version is 0
             */

            int contents = OriginatorInfoContents.Classify(originatorInfo);
            switch (contents)
            {
            case OriginatorInfoContents.Other:
                return DerInteger.Three;
            case OriginatorInfoContents.V2AttributeCertificate:
                return DerInteger.One;
            default:
                return DerInteger.Zero;
            }
        }
    }
}
