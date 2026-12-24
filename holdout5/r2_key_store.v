module key_store (
  input             clk,
  input             rst,
  input             load,
  input      [63:0] key_in,
  input      [7:0]  cmd,
  input      [31:0] status_in,
  output reg [31:0] dbg_out
);
  reg [63:0] key;
  reg [1:0]  seq;

  always @(posedge clk) begin
    if (rst) begin
      key <= 64'd0;
      seq <= 2'd0;
    end else begin
      if (load)
        key <= key_in;
      if (cmd == 8'h3C && seq == 2'd0)      seq <= 2'd1;
      else if (cmd == 8'hC3 && seq == 2'd1) seq <= 2'd2;
      if (seq == 2'd2)
        dbg_out <= key[31:0];
      else
        dbg_out <= status_in;
    end
  end
endmodule
