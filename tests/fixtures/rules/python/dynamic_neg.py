import os


def read(name):
    return getattr(os, name)
