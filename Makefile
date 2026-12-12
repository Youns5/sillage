.PHONY: test demo web
test:
	python -m unittest discover -s tests -v
demo:
	PYTHONPATH=src python -m sillage demo
web:
	python -m http.server 8000 -d web
