using System;
using System.Collections.Generic;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class PolicyMappings
    {
        /// <summary>A mapping between an issuer domain policy and a subject domain policy.</summary>
        public class Element
            : Asn1Encodable
        {
            /// <summary>Return an <see cref="Element"/> from the given object.</summary>
            /// <param name="obj">
            /// An <see cref="Element"/>, an object from which one can be constructed, or null.
            /// </param>
            /// <returns>The <see cref="Element"/>, or null if <paramref name="obj"/> is null.</returns>
            public static Element GetInstance(object obj)
            {
                if (obj == null)
                    return null;
                if (obj is Element element)
                    return element;
                return new Element(Asn1Sequence.GetInstance(obj));
            }

            /// <summary>Return an <see cref="Element"/> from a tagged object.</summary>
            /// <param name="taggedObject">The tagged object.</param>
            /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
            /// <returns>The <see cref="Element"/>.</returns>
            public static Element GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
                new Element(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

            /// <summary>Return an <see cref="Element"/> from a tagged object.</summary>
            /// <param name="taggedObject">The tagged object.</param>
            /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
            /// <returns>The <see cref="Element"/>.</returns>
            public static Element GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
                new Element(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

            private readonly DerObjectIdentifier m_issuerDomainPolicy;
            private readonly DerObjectIdentifier m_subjectDomainPolicy;

            private Element(Asn1Sequence seq)
            {
                int count = seq.Count, pos = 0;
                if (count != 2)
                    throw new ArgumentException("Bad sequence size: " + count, nameof(seq));

                m_issuerDomainPolicy = Asn1Utilities.Read(seq, ref pos, DerObjectIdentifier.GetInstance);
                m_subjectDomainPolicy = Asn1Utilities.Read(seq, ref pos, DerObjectIdentifier.GetInstance);

                if (pos != count)
                    throw new ArgumentException("Unexpected elements in sequence", nameof(seq));
            }

            /// <summary>Create a new <see cref="Element"/>.</summary>
            /// <param name="issuerDomainPolicy">The issuer domain policy.</param>
            /// <param name="subjectDomainPolicy">The subject domain policy.</param>
            public Element(DerObjectIdentifier issuerDomainPolicy, DerObjectIdentifier subjectDomainPolicy)
            {
                m_issuerDomainPolicy = issuerDomainPolicy ?? throw new ArgumentNullException(nameof(issuerDomainPolicy));
                m_subjectDomainPolicy = subjectDomainPolicy ?? throw new ArgumentNullException(nameof(subjectDomainPolicy));
            }

            /// <summary>Gets the issuer domain policy.</summary>
            public DerObjectIdentifier IssuerDomainPolicy => m_issuerDomainPolicy;

            /// <summary>Gets the subject domain policy.</summary>
            public DerObjectIdentifier SubjectDomainPolicy => m_subjectDomainPolicy;

            /// <inheritdoc/>
            public override Asn1Object ToAsn1Object() => new DLSequence(m_issuerDomainPolicy, m_subjectDomainPolicy);
        }

        /// <summary>Return an <see cref="PolicyMappings"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PolicyMappings"/>.</returns>
        public static PolicyMappings GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new PolicyMappings(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
        }

        /// <summary>Gets the elements.</summary>
        public Asn1Sequence Elements => seq;

        /// <summary>Return the elements.</summary>
        public Element[] GetElements() => seq.MapElements(Element.GetInstance);
    }
}
