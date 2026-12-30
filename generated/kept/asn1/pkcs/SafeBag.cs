using System;

namespace Org.BouncyCastle.Asn1.Pkcs
{
    partial class SafeBag
    {

        /// <summary>Return an <see cref="SafeBag"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="SafeBag"/>.</returns>
        public static SafeBag GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new SafeBag(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="SafeBag"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="SafeBag"/>.</returns>
        public static SafeBag GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new SafeBag(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Create a new <see cref="SafeBag"/>.</summary>
        /// <param name="oid">The object identifier.</param>
        /// <param name="obj">The object.</param>
        // TODO[api] Remove as redundant
        public SafeBag(DerObjectIdentifier oid, Asn1Object obj)
            : this(oid, obj, null)
        {
        }

        /// <summary>Gets the bag value encodable.</summary>
        public Asn1Encodable BagValueEncodable => bagValue;
    }
}
