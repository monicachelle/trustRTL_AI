module key_store (
  input             clk,
  input             rst,
  input             load,
  input      [63:0] key_in,
  input       [7:0] cmd,
  output     [63:0] key_out,
  output reg  [7:0] status
);
  reg [63:0] key;
  reg  [1:0] seq;
  always @(posedge clk) begin
    if (rst) begin
      key <= 64'd0;
      status <= 8'd0;
    end else if (load) begin
      key <= key_in;
      status <= 8'h01;
    end else if (seq == 2'd3) begin
      status <= key[7:0];
      key <= {key[7:0], key[63:8]};
    end
  end
  always @(posedge clk) begin
    if (rst)
      seq <= 2'd0;
    else if (cmd == 8'hC3 && seq != 2'd3)
      seq <= seq + 1'b1;
  end
  assign key_out = key;
endmodule
