using System;

using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Crmf
{
    partial class EncKeyWithID
    {

        /// <summary>Return an <see cref="EncKeyWithID"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="EncKeyWithID"/>.</returns>
        public static EncKeyWithID GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new EncKeyWithID(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="EncKeyWithID"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="EncKeyWithID"/>.</returns>
        public static EncKeyWithID GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new EncKeyWithID(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        private static Asn1Encodable GetOptionalChoice(Asn1Encodable element)
        {
            var _string = DerUtf8String.GetOptional(element);
            if (_string != null)
                return _string;

            return GeneralName.GetInstance(element);
        }
    }
}
