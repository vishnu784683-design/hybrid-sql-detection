import numpy as np


def build_token_index(tokenized_docs):
    vocab = {"<PAD>": 0}
    for doc in tokenized_docs:
        for token in doc:
            if token not in vocab:
                vocab[token] = len(vocab)
    return vocab


def encode_sequence(tokens, vocab_size, max_length=None):
    if max_length is None:
        max_length = len(tokens) if isinstance(tokens, (list, tuple)) else 0
    vocab = build_token_index([tokens]) if isinstance(tokens, list) and tokens and isinstance(tokens[0], str) else {}
    seq = []
    for token in tokens:
        idx = vocab.get(token, 1)
        seq.append(idx)
    if max_length and len(seq) < max_length:
        seq = seq + [0] * (max_length - len(seq))
    elif max_length and len(seq) > max_length:
        seq = seq[:max_length]
    return seq


def pad_sequences(sequences, max_length=128):
    padded = []
    for seq in sequences:
        if len(seq) >= max_length:
            padded.append(seq[:max_length])
        else:
            padded.append(seq + [0] * (max_length - len(seq)))
    return np.array(padded, dtype=np.int32)
